"""From the camera's on/off reports to the messages Protect gets."""

import asyncio
import json

import pytest

from reolink_protect_camera_bridge.detections import CameraDetections, jpeg_size, open_history
from reolink_protect_camera_bridge.events import EventSink
from reolink_protect_camera_bridge.onvif import Event

JPEG = b"\xff\xd8\xff\xe0\x00\x04ab\xff\xc0\x00\x11\x08\x02\xd0\x07\x80" + bytes(12)


class Rig:
    def __init__(self, **options):
        self.now, self.sent, self.connected = 100.0, [], True
        self.settings = {"enableSmartDetect": ["person", "vehicle"], "zones": {
            "1": {"objectTypes": ["person"]}, "3": {"objectTypes": ["person", "vehicle"]}}}
        self.motion = {"enable": False}
        self.source = CameraDetections(None, clock=lambda: self.now, **options)
        self.sink = EventSink(self.send, lambda: 1_000_000 + int(self.now * 1000), lambda wall: wall - 900_000,
                              lambda: self.settings, self.picture, lambda: self.motion)

    async def send(self, function, payload):
        assert function == ("EventAnalytics" if payload["edgeType"] in ("start", "stop") else "EventSmartDetect")
        if self.connected:
            self.sent.append(json.loads(json.dumps(payload)))
        return int(self.connected)

    async def picture(self):
        return JPEG

    def report(self, rule, on, operation="Changed"):
        self.source.report(self.sink, Event(f"RuleEngine/MyRuleDetector/{rule}", operation, {},
                                            {"State": str(on).lower()}))

    async def run(self, seconds):
        for _ in range(int(seconds)):
            self.now += 1
            await asyncio.sleep(0)
            await self.source.tick(self.sink)
            await self.source.tick_motion(self.sink)

    def edges(self):
        return [p["edgeType"] for p in self.sent]


@pytest.fixture
def rig():
    return Rig()


async def test_the_real_walk_becomes_one_event(rig):
    """The reports of the walk past a Duo Floodlight: 0.1 s, 0.4 s and 5 s, with gaps of 8.5 and 10.1 s."""
    for seen, gap in ((0.1, 8.5), (0.4, 10.1), (5, 0)):
        rig.report("PeopleDetect", True)
        await rig.run(max(seen, 1))
        rig.report("PeopleDetect", False)
        await rig.run(gap)
    await rig.run(20)
    assert rig.edges().count("enter") == rig.edges().count("leave") == 1
    enter, leave = rig.sent[0], rig.sent[-1]
    assert (enter["edgeType"], leave["edgeType"]) == ("enter", "leave")
    assert enter["clockWall"] == 1_100_000 and enter["clockStream"] == 200_000, "dated when the camera saw it"
    assert enter["objectTypes"] == ["person"] and enter["descriptors"][0]["zones"] == [1, 3]
    assert set(enter["zonesStatus"]) == {"1", "3"}
    trackers = {d["trackerID"] for p in rig.sent for d in p["descriptors"]}
    assert len(trackers) == 1
    [crop] = leave["smartDetectSnapshots"]
    assert crop["trackerID"] in trackers and crop["smartDetectSnapshotType"] == "person"
    assert (crop["smartDetectSnapshotWidth"], crop["smartDetectSnapshotHeight"]) == (1920, 720)
    for name in (crop["smartDetectSnapshot"], leave["smartDetectSnapshotFullFoV"]):
        assert rig.sink.snapshot(name) == JPEG, "Protect asks for these by name"
    walls = [p["clockWall"] for p in rig.sent]
    assert walls == sorted(walls)


async def test_two_kinds_share_an_event_and_the_next_one_is_new(rig):
    rig.report("PeopleDetect", True)
    await rig.run(2)
    rig.report("VehicleDetect", True)
    await rig.run(2)
    rig.report("PeopleDetect", False)
    rig.report("VehicleDetect", False)
    await rig.run(20)
    assert rig.sent[-1]["objectTypes"] == ["person", "vehicle"] and len(rig.sent[-1]["smartDetectSnapshots"]) == 2
    first = {d["trackerID"] for p in rig.sent for d in p["descriptors"]}
    rig.sent.clear()
    rig.report("PeopleDetect", True)
    await rig.run(1)
    await rig.run(1)
    assert rig.edges()[0] == "enter" and rig.sent[0]["eventId"] == 2
    assert rig.sent[0]["descriptors"][0]["trackerID"] not in first


async def test_ignored_reports(rig):
    rig.report("VehicleDetect", True, "Initialized")  # parked since before we started
    rig.report("DogCatDetect", True)  # not enabled in Protect
    rig.report("Motion", True)
    rig.report("FaceDetect", True)
    await rig.run(3)
    assert rig.sent == [] and rig.source.visit is None


async def test_something_that_stays_ends_after_the_limit_and_does_not_restart(rig):
    rig.report("VehicleDetect", True)
    await rig.run(400)
    assert rig.edges().count("enter") == rig.edges().count("leave") == 1 and rig.edges()[-1] == "leave"


async def test_enter_waits_for_protect(rig):
    rig.connected = False
    rig.report("PeopleDetect", True)
    await rig.run(3)
    rig.connected = True
    await rig.run(2)
    assert rig.edges() == ["enter", "moving"] and rig.sent[0]["clockWall"] == 1_100_000


async def test_resubscribing_continues_the_event(rig):
    rig.report("PeopleDetect", True)
    await rig.run(2)
    rig.source.active.clear()  # the subscription failed
    await rig.run(10)
    rig.report("PeopleDetect", True, "Initialized")
    await rig.run(10)
    assert "leave" not in rig.edges()


async def test_everything_is_kept_on_file(rig, tmp_path):
    rig.source.history = open_history(tmp_path / "detections.jsonl")
    rig.report("Motion", True)
    rig.report("PeopleDetect", True)
    await rig.run(2)
    rig.report("PeopleDetect", False)
    await rig.run(20)
    lines = [json.loads(line) for line in (tmp_path / "detections.jsonl").read_text().splitlines()]
    assert [line.get("camera") or line["protect"] for line in lines] == ["Motion", "PeopleDetect", "enter", "PeopleDetect",
                                                                         "leave"]
    assert lines[-1]["quiet_s"] > 15 and lines[-1]["sent"] and all("time" in line for line in lines)


async def test_plain_motion_follows_the_switch_in_protect(rig):
    rig.report("MotionAlarm", True)
    await rig.run(3)
    assert rig.sent == [], "off in Protect"
    rig.motion["enable"] = True
    await rig.run(3)
    rig.report("MotionAlarm", False)
    await rig.run(3)
    assert rig.edges() == ["start", "stop"] and rig.sent[0]["eventId"] == rig.sent[1]["eventId"] == 1
    rig.report("MotionAlarm", True)
    await rig.run(3)
    rig.motion["enable"] = False
    await rig.run(3)
    assert rig.edges() == ["start", "stop"] * 2, "switching it off ends the open event"


def test_jpeg_size():
    assert jpeg_size(JPEG) == (1920, 720)
    assert jpeg_size(b"") == jpeg_size(b"\xff\xd8\xff\xd9") == (0, 0)


async def test_events_with_other_names():
    rig = Rig(event_names={"HumanDetect": "person"})
    rig.report("HumanDetect", True)
    rig.report("PeopleDetect", True)
    await rig.run(1)
    rig.report("PeopleDetect", False)
    await rig.run(30)
    assert rig.edges().count("enter") == 1 and "leave" not in rig.edges(), "the other one is still on"
    rig.report("HumanDetect", False)
    await rig.run(20)
    assert rig.edges()[-1] == "leave" and rig.sent[-1]["objectTypes"] == ["person"]
