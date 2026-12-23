"""What goes wrong in real life: lost connections, failed pictures, clocks that jump, and objects outside the zones."""

import asyncio

import pytest
from test_boxes import ASPECT, SQUARE, WalkRig
from test_detections import Rig
from test_onvif import PASSWORD, camera, note  # noqa: F401

from reolink_protect_camera_bridge import boxes, config, detections, onvif, profiles
from reolink_protect_camera_bridge.baichuan import Box, Picture
from reolink_protect_camera_bridge.boxes import BoxFeed
from reolink_protect_camera_bridge.detections import CameraDetections
from reolink_protect_camera_bridge.onvif import Event, OnvifClient


def person(x=0.1, kind=1):
    return Box(x, 0.4, 0.05, 0.3, 80, 1, kind, "")


def see(rig, *found):
    rig.source.boxes.follower.update(found, rig.sink.now_ms())


async def test_the_end_reaches_protect_after_a_lost_connection():
    rig = Rig()
    rig.report("PeopleDetect", True)
    await rig.run(2)
    rig.report("PeopleDetect", False)
    rig.connected = False
    await rig.run(20)
    ended = rig.sink.now_ms()
    await rig.run(60)
    rig.connected = True
    await rig.run(3)
    assert rig.edges().count("leave") == 1 and rig.sent[-1]["clockWall"] <= ended
    assert rig.sent[-1]["smartDetectSnapshots"]


async def test_the_end_of_plain_motion_reaches_protect_too():
    rig = Rig()
    rig.motion["enable"] = True
    rig.report("MotionAlarm", True)
    await rig.run(2)
    rig.connected = False
    rig.report("MotionAlarm", False)
    await rig.run(5)
    rig.connected = True
    await rig.run(3)
    assert rig.edges() == ["start", "stop"]


async def test_a_failing_close_up_does_not_lose_the_end():
    rig = WalkRig()

    async def broken(shot, aspect):
        raise OSError("no memory")

    rig.source.cut = broken
    await rig.play()
    assert rig.edges()[-1] == "leave"


async def test_a_car_that_leaves_later_gets_a_new_close_up(monkeypatch):
    rig = WalkRig()
    rig.settings["enableSmartDetect"] = ["vehicle"]
    rig.settings["zones"] = {}
    scene = []
    monkeypatch.setattr(boxes, "decode_boxes", lambda header: scene)
    feed = rig.source.boxes

    async def drive(places, seconds=1.0):
        for x in places:
            scene[:] = [Box(x, 0.4, 0.2, 0.3, 90, 2, 2, "")]
            rig.now += seconds
            feed.take(Picture(True, b"", "h264", b"v"), rig.sink.now_ms())
            await rig.source.tick(rig.sink)

    rig.report("VehicleDetect", True)
    await drive([0.1, 0.2, 0.3, 0.4])
    rig.report("VehicleDetect", False)
    await drive([0.4] * 3600, 2.0)  # parked for two hours, always boxed
    assert rig.edges()[-1] == "leave"
    rig.cuts.clear()
    left = rig.sink.now_ms()
    rig.report("VehicleDetect", True)
    await drive([0.35, 0.3, 0.2, 0.1])
    rig.report("VehicleDetect", False)
    await rig.run(30)
    assert rig.cuts and rig.cuts[0].ms >= left


async def test_a_person_outside_the_zones_called_an_animal_once_stays_out():
    rig = WalkRig()
    rig.settings["zones"] = {"5": {"objectTypes": ["person", "animal"], "coord": SQUARE["sky"]}}
    rig.report("PeopleDetect", True)
    rig.report("DogCatDetect", True)
    for step in range(8):
        see(rig, person(0.1 + step / 50))
        await rig.run(1)
    assert rig.sent == []


async def test_objects_that_never_enter_a_zone_are_left_out_and_the_zone_gets_its_end():
    rig = WalkRig()
    rig.settings["zones"] = {"2": {"objectTypes": ["person", "vehicle"], "coord": SQUARE["left"]}}
    rig.report("PeopleDetect", True)
    rig.report("VehicleDetect", True)
    for step in range(10):  # the person walks out of the zone; the car drives outside it all the time
        see(rig, person(0.3 + step / 25), Box(0.95 - step / 40, 0.1, 0.04, 0.1, 90, 1, 2, ""))
        await rig.run(1)
    rig.report("PeopleDetect", False)
    rig.report("VehicleDetect", False)
    await rig.run(30)
    leave = rig.sent[-1]
    assert leave["edgeType"] == "leave" and set(leave["zonesStatus"]) == {"2"}
    assert all(p["objectTypes"] == ["person"] for p in rig.sent)


async def test_a_kind_no_zone_wants_is_not_sent_without_a_box_either():
    rig = Rig()
    rig.settings["zones"] = {"1": {"objectTypes": ["person"]}}
    rig.report("VehicleDetect", True)
    await rig.run(25)
    assert rig.sent == []


async def test_someone_who_came_while_the_camera_was_away_counts():
    rig = Rig()
    rig.report("PeopleDetect", False, "Initialized")
    rig.report("VehicleDetect", True, "Initialized")
    rig.source.active.clear()  # the subscription failed; on the next one:
    rig.report("PeopleDetect", True, "Initialized")
    rig.report("VehicleDetect", True, "Initialized")
    await rig.run(3)
    assert rig.sent[0]["objectTypes"] == ["person"], "the car was already there before"


async def test_a_clock_that_jumps_back_does_not_freeze_objects():
    rig = WalkRig()
    see(rig, person())
    rig.now -= 3600
    assert rig.source.boxes.current(rig.sink.now_ms()) == []
    see(rig, person(0.5))
    assert len(rig.source.boxes.follower.tracks) == 1


async def test_a_short_hold_still_waits_for_a_box():
    rig = WalkRig(hold_s=1)
    rig.report("PeopleDetect", True)
    rig.report("PeopleDetect", False)
    await rig.run(10)
    assert rig.edges()[0] == "enter" and rig.edges()[-1] == "leave"


async def test_a_failed_picture_is_tried_again():
    rig, answers = Rig(), [None, None]
    good = rig.sink.picture

    async def picture():
        return answers.pop() if answers else await good()

    rig.sink.picture = picture
    rig.report("PeopleDetect", True)
    await rig.run(30)
    rig.report("PeopleDetect", False)
    await rig.run(20)
    assert rig.sent[-1]["smartDetectSnapshotFullFoV"]


@pytest.mark.parametrize("late", [0, 2])
def test_the_best_picture_is_kept_with_its_box(late, monkeypatch):
    monkeypatch.setattr(boxes, "decode_boxes", lambda header: [person(header[0] / 100)] if header else [])
    feed = BoxFeed(None, ASPECT, late=late)
    for number in range(8):
        header = bytes([10 + number]) if number == 5 else b""
        feed.take(Picture(number == 0, header, "h265", bytes([number])), 1000 + number)
    [track] = feed.follower.tracks
    assert track.shot.video == tuple(bytes([n]) for n in range(6 - late))
    assert track.shot.rect[0] == 0.15 and track.shot.ms == 1005 and track.shot.codec == "h265"


async def test_the_camera_is_not_hammered(camera, monkeypatch):  # noqa: F811
    """A refused login could lock the account; an empty answer that comes at once must not become a busy loop."""
    fake, port = camera
    waits, sleep = [], asyncio.sleep
    monkeypatch.setattr(detections.asyncio, "sleep", lambda s: waits.append(s) or sleep(0.001 if s >= 10 else s))
    rig = Rig()
    source = CameraDetections(OnvifClient("127.0.0.1", port, "viewer", "wrong"))
    job = asyncio.create_task(source.run(rig.sink))
    await sleep(0.3)
    job.cancel()
    await asyncio.gather(job, return_exceptions=True)
    assert [w for w in waits if w >= 10][:5] == [10, 30, 300, 300, 300]
    fake.batches, fake.calls = [""] * 5000, []
    async with OnvifClient("127.0.0.1", port, "viewer", PASSWORD) as client:
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.5):
                async for _ in client.events():
                    pass
    assert len(fake.calls) < 10


async def test_a_refused_renewal_keeps_the_subscription(camera, monkeypatch):  # noqa: F811
    fake, port = camera
    monkeypatch.setattr(onvif, "LEASE_S", 0)
    fake.batches = [note("PeopleDetect", "true"), note("PeopleDetect", "false"), note("PeopleDetect", "true")]
    answer, seen = OnvifClient.call, []

    async def call(self, path, action, body, **options):
        if "<Renew" in body:
            raise onvif.OnvifError("HTTP 200 with an empty answer")
        return await answer(self, path, action, body, **options)

    monkeypatch.setattr(OnvifClient, "call", call)
    async with OnvifClient("127.0.0.1", port, "viewer", PASSWORD) as client:
        async for event in client.events():
            seen.append(event.active)
            if len(seen) == 3:
                break
    assert seen == [True, False, True]


def test_a_deleted_property_is_off():
    assert Event("a/PeopleDetect", "Deleted", {}, {"State": "true"}).active is False


def test_config_mistakes_are_named(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("name: [")
    with pytest.raises(config.ConfigError, match="YAML"):
        config.load(path)
    base = {"controller": "192.0.2.1", "camera": {"type": "generic", "host": "192.0.2.2", "main_path": "m"}}
    for name, value in (("port", "abc"), ("onvif_port", "8000"), ("onvif_port", 99999), ("baichuan_port", 0), ("boxes_late", 2.7)):
        with pytest.raises(config.ConfigError, match=f"camera.{name}"):
            config.parse({**base, "camera": {**base["camera"], name: value}})


async def test_a_person_boxed_as_an_animal_is_still_reported():
    rig = WalkRig()
    rig.settings["zones"] = {"1": {"objectTypes": ["person"]}}
    rig.report("DogCatDetect", True)
    rig.report("PeopleDetect", True)
    for step in range(8):
        see(rig, person(0.1 + step / 50, kind=3))
        await rig.run(1)
    assert rig.edges()[0] == "enter" and rig.sent[0]["objectTypes"] == ["person"]


async def test_a_new_event_waits_for_the_end_of_the_last_one():
    rig = Rig()
    rig.report("PeopleDetect", True)
    await rig.run(2)
    rig.report("PeopleDetect", False)
    rig.connected = False
    await rig.run(20)
    rig.report("PeopleDetect", True)
    seen = rig.sink.now_ms()
    await rig.run(5)
    rig.connected = True
    await rig.run(3)
    order = [(p["eventId"], p["edgeType"]) for p in rig.sent if p["edgeType"] != "moving"]
    assert order == [(1, "enter"), (1, "leave"), (2, "enter")]
    assert next(p for p in rig.sent if p["eventId"] == 2)["clockWall"] == seen


async def test_the_end_of_motion_keeps_its_time_during_an_outage():
    rig = Rig()
    rig.motion["enable"] = True
    rig.report("MotionAlarm", True)
    await rig.run(2)
    rig.report("MotionAlarm", False)
    rig.connected = False
    await rig.run(1)
    ended = rig.sink.now_ms()
    await rig.run(60)
    rig.connected = True
    await rig.run(2)
    assert rig.sent[-1]["edgeType"] == "stop" and rig.sent[-1]["clockWall"] == ended


class Quiet:
    """An ONVIF client on which nothing happens."""

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        pass

    async def sync_clock(self):
        pass

    async def events(self):
        await asyncio.sleep(3600)
        yield


async def stop(rig):
    rig.source.client = Quiet()
    rig.source.update_s = 0.01
    job = asyncio.create_task(rig.source.run(rig.sink))
    await asyncio.sleep(0.1)
    job.cancel()
    await asyncio.gather(job, return_exceptions=True)


async def test_stopping_ends_what_is_open():
    rig = Rig()
    rig.motion["enable"] = True
    rig.report("PeopleDetect", True)
    rig.report("MotionAlarm", True)
    await rig.run(2)
    rig.source.hold_s = 1e9
    await stop(rig)
    assert rig.edges().count("leave") == rig.edges().count("stop") == 1
    assert rig.sent[-1].get("smartDetectSnapshots", []) == [], "nobody will be there to hand over the pictures"


async def test_stopping_while_close_ups_are_cut_ends_the_event_too():
    rig = WalkRig()

    async def slow(shot, aspect):
        await asyncio.sleep(3600)

    rig.source.cut = slow
    play = asyncio.create_task(rig.play())
    for _ in range(20000):
        await asyncio.sleep(0)
        if rig.source.visit is None and rig.source.unsent:
            break
    play.cancel()
    await asyncio.gather(play, return_exceptions=True)
    assert "leave" not in rig.edges()
    await stop(rig)
    assert rig.edges()[-1] == "leave"


def test_a_better_picture_replaces_the_first(monkeypatch):
    size = [0.1]
    monkeypatch.setattr(boxes, "decode_boxes", lambda header: [Box(0.3, 0.3, size[0], 0.3, 80, 1, 1, "")])
    feed = BoxFeed(None, ASPECT)
    for number, width in enumerate((0.05, 0.08, 0.06)):
        size[0] = width
        feed.take(Picture(number == 0, b"", "h264", bytes([number])), 1000 + number)
    [track] = feed.follower.tracks
    assert track.shot.rect[2] == 0.08


async def test_events_wait_until_protect_has_greeted_us(monkeypatch):
    from reolink_protect_camera_bridge import avclient

    client, sent, now = avclient.AvClient(None), [], [1000.0]

    async def send(function, payload):
        sent.append(function)
        return 1

    monkeypatch.setattr(avclient.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(client, "send", send)
    client.greeting()
    assert await client.send_event("EventSmartDetect", {}) == 0
    now[0] += avclient.GREETING_S + 1  # it never came: better to try than to stay silent
    assert await client.send_event("EventSmartDetect", {}) == 1
    client.greeting()
    client.greeted()
    assert await client.send_event("EventSmartDetect", {}) == 1 and len(sent) == 2


@pytest.mark.parametrize(("section", "value", "named"), [
    ("console", {"snapshot_ports": 7444}, "console.snapshot_ports"), ("console", {"fingerprints": ["ab"]}, "fingerprints"),
    ("overrides", {"main": {"width": [1]}}, "overrides.main.width"), ("announce_port", 99999, "announce_port")])
def test_config_mistakes_elsewhere_are_named_too(section, value, named):
    raw = {"controller": "192.0.2.1", "camera": {"type": "generic", "host": "192.0.2.2", "main_path": "m"}, section: value}
    if section == "announce_port":
        raw |= {"adoption": {"mode": "discover"}, "bind_ip": "192.0.2.3"}
    with pytest.raises(config.ConfigError, match=named):
        config.parse(raw)


def test_a_damaged_profile_is_named(tmp_path):
    (tmp_path / "mine.yaml").write_text("")
    with pytest.raises(ValueError, match="mine.yaml is incomplete"):
        profiles.load(str(tmp_path / "mine.yaml"))
