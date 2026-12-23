"""Three quick tries after a refused login, then one every 5 minutes: on every connection to the camera."""

from datetime import timedelta

import pytest

from reolink_protect_camera_bridge import boxes, cli, feed, onvif
from reolink_protect_camera_bridge.baichuan import BaichuanError, BaichuanLoginError
from reolink_protect_camera_bridge.config import StreamOverride
from reolink_protect_camera_bridge.probe import ProbeError

REFUSED = "method DESCRIBE failed: 401 Unauthorized"


class Enough(BaseException):
    pass


@pytest.fixture
def waits(monkeypatch):
    found = []

    async def sleep(seconds):
        found.append(seconds)
        if len(found) == 6:
            raise Enough

    for module in (boxes, cli):
        monkeypatch.setattr(module.asyncio, "sleep", sleep)
    return found


@pytest.mark.parametrize(("error", "expected"), [(REFUSED, [5, 10, 300, 300, 300, 300]),
                                                 ("No route to host", [5, 10, 20, 40, 60, 60])])
async def test_reading_the_camera_at_the_start(waits, monkeypatch, error, expected):
    async def probe(url, override):
        raise ProbeError(error)

    monkeypatch.setattr(cli, "probe", probe)
    with pytest.raises(Enough):
        await cli._probe("rtsp://x", StreamOverride(), "main", retry=True)
    assert waits == expected


@pytest.mark.parametrize(("error", "expected"), [(BaichuanLoginError("status 401"), [10, 30, 300, 300, 300, 300]),
                                                 (BaichuanError("gone"), [10, 30, 60, 60, 60, 60])])
async def test_the_boxes(waits, error, expected):
    class Client:
        async def __aenter__(self):
            raise error

        async def __aexit__(self, *_):
            pass

    with pytest.raises(Enough):
        await boxes.BoxFeed(Client(), 2.0).run(lambda: 0)
    assert waits == expected


async def test_the_video(monkeypatch):
    source = feed.Feed("rtsp://192.0.2.1/x", "main")
    monkeypatch.setattr(source, "command", lambda: ["sh", "-c", f"cat >/dev/null; echo '{REFUSED}' >&2; exit 1"])
    waits = []
    for _ in range(4):
        await source._stream()
        waits.append(round(source.not_before - feed.time.monotonic()))
    assert waits == [2, 4, 300, 300]


async def test_listen_waits_after_refused_logins(monkeypatch):
    waits = []

    class Client:
        clock_offset = timedelta()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            pass

        async def sync_clock(self):
            pass

        async def topics(self):
            return []

        async def events(self):
            raise onvif.OnvifLoginError("refused")
            yield

    async def sleep(seconds):
        waits.append(seconds)
        if len(waits) == 4:
            raise TimeoutError

    monkeypatch.setattr(onvif.asyncio, "sleep", sleep)
    await onvif.listen(Client(), 60)
    assert waits == [5, 5, 300, 300]
