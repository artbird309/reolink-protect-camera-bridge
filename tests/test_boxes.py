"""Following objects, on the boxes of a real walk past a parked car."""

import subprocess
from pathlib import Path

import pytest
from test_detections import JPEG, Rig

from reolink_protect_camera_bridge import boxes as module
from reolink_protect_camera_bridge.baichuan import Box, Picture
from reolink_protect_camera_bridge.boxes import BoxFeed, Follower, Shot, crop, crop_area
from reolink_protect_camera_bridge.detections import inside, jpeg_size

ASPECT = 4608 / 1728


def walk():
    for line in (Path(__file__).parent / "data/walk.txt").read_text().splitlines()[1:]:
        seconds, *boxes = line.split(" | ")
        found = []
        for box in boxes:
            numbers, *values = box.split()
            confidence, x, y, w, h = values
            found.append(Box(*map(float, (x, y, w, h)), int(confidence), *map(int, numbers.split("/")), ""))
        yield float(seconds), found


def test_the_walk_is_followed_and_the_parked_car_is_not():
    follower, seen = Follower(ASPECT), {}
    for seconds, boxes in walk():
        now = 100_000 + int(seconds * 1000)
        for track in follower.update(boxes, now):
            if track.interesting(now):
                seen.setdefault(track.number, []).append(track)
    assert not any(track.moved and not track.living for found in seen.values() for track in found), "the car is parked"
    tracks = {number: found[-1] for number, found in seen.items() if len(found) > 2}
    assert 1 <= len(tracks) <= 3, "the camera itself used ten numbers"
    assert all(t.living and t.kinds.most_common(1)[0][0] == "person" for t in tracks.values())


class WalkRig(Rig):
    """The whole path from the camera's reports and boxes to Protect."""

    def __init__(self, **options):
        self.cuts = []
        super().__init__(boxes=BoxFeed(None, ASPECT), cut=self.cut, **options)
        self.settings["enableSmartDetect"] = ["person", "vehicle", "animal"]

    async def cut(self, shot, aspect):
        self.cuts.append(shot)
        return JPEG

    async def play(self):
        start, tick = self.now, 0.0
        reports = [(11.15, True), (11.3, False), (22.2, True), (29.6, False)]  # what ONVIF said, on the same clock
        for number, (seconds, boxes) in enumerate(walk()):
            self.now = start + seconds
            while reports and reports[0][0] <= seconds:
                self.report("PeopleDetect", reports.pop(0)[1])
            with pytest.MonkeyPatch.context() as patch:
                patch.setattr(module, "decode_boxes", lambda header, found=boxes: found)
                self.source.boxes.take(Picture(number % 15 == 0, b"", "h264", b"%d" % number), self.sink.now_ms())
            if seconds - tick >= self.source.update_s:
                tick = seconds
                await self.source.tick(self.sink)
        await self.run(30)


async def test_the_walk_becomes_one_person_with_real_boxes():
    rig = WalkRig()
    await rig.play()
    assert rig.edges()[0] == "enter" and rig.edges()[-1] == "leave" and rig.edges().count("moving") > 8
    descriptors = [d for p in rig.sent for d in p["descriptors"]]
    assert {d["objectType"] for d in descriptors} == {"person"}, "the car is parked, and the animals were the person"
    assert len({d["trackerID"] for d in descriptors}) <= 2
    assert all(d["coord"][2] < 250 for d in descriptors), "none is the whole picture"
    lefts = [d["coord"][0] for d in descriptors]
    assert min(lefts) < 250 and max(lefts) > 600, "both halves of the picture"
    leave = rig.sent[-1]
    crops = leave["smartDetectSnapshots"]
    assert len(crops) == len(rig.cuts) <= 2 and all(c["coord"][2] < 250 for c in crops)
    assert leave["smartDetectSnapshotFullFoV"] and str(crops[0]["trackerID"]) in leave["trackerIDAttrMap"]


async def test_a_box_is_sent_once_with_the_time_the_camera_saw_it():
    """An old box sent again as if it were new would stay behind the person."""
    rig = WalkRig(update_s=0.3)
    rig.report("PeopleDetect", True)
    follower, start = rig.source.boxes.follower, rig.now
    for step in range(20):  # ticks every 0.1 s, but a new box only every 0.5 s
        rig.now = start + step / 10
        if step % 5 == 0:
            follower.update([Box(0.1 + step / 50, 0.4, 0.05, 0.3, 80, 1, 1, "")], rig.sink.now_ms())
        await rig.source.tick(rig.sink)
    assert rig.edges() == ["enter", "moving", "moving", "moving"]
    assert [p["clockWall"] - 1_000_000 - int(start * 1000) for p in rig.sent] == [0, 500, 1000, 1500]
    assert rig.sent[1]["displayTimeoutMSec"] == 600


SQUARE = {"left": [0, 0, 500, 0, 500, 1000, 0, 1000], "sky": [0, 0, 1000, 0, 1000, 30, 0, 30]}


async def test_zones_go_by_where_the_box_is():
    rig = WalkRig()
    rig.settings["zones"] = {"2": {"objectTypes": ["person"], "coord": SQUARE["left"]},
                             "5": {"objectTypes": ["person"], "coord": SQUARE["sky"]}}
    await rig.play()
    assert rig.edges()[0] == "enter" and rig.sent[0]["descriptors"][0]["zones"] == [2]
    assert any(d["zones"] == [] for p in rig.sent for d in p["descriptors"]), "it left the zone on the way"
    rig = WalkRig()
    rig.settings["zones"] = {"5": {"objectTypes": ["person"], "coord": SQUARE["sky"]}}
    await rig.play()
    assert rig.sent == []


async def test_without_a_box_the_event_still_goes_out():
    rig = WalkRig()
    rig.report("PeopleDetect", True)
    await rig.run(1)
    assert rig.sent == [], "a box may still come"
    await rig.run(3)
    assert rig.edges()[0] == "enter" and rig.sent[0]["descriptors"][0]["coord"] == [0, 0, 1000, 1000]


def test_inside():
    assert inside(100, 100, SQUARE["left"]) and not inside(600, 100, SQUARE["left"])


def test_crop_area_stays_in_the_picture():
    for rect in ((0, 0, 0.02, 0.05), (0.97, 0.9, 0.03, 0.1), (0.2, 0.1, 0.6, 0.9), (0, 0, 1, 1)):
        x, y, w, h = crop_area(rect, ASPECT)
        assert x >= 0 and y >= 0 and x + w <= 1.0001 and y + h <= 1.0001 and w * h >= rect[2] * rect[3]


@pytest.mark.parametrize("codec", ["h264", "h265"])
async def test_close_up_is_cut_from_the_right_picture(codec, tmp_path):
    """A white block moves 60 pixels per picture; the cut at its place in the tenth must have it in the middle."""
    raw = subprocess.run(
        ["ffmpeg", "-nostdin", "-loglevel", "error", "-f", "lavfi", "-i", "color=black:size=1536x576:rate=15", "-f", "lavfi",
         "-i", "color=white:size=60x120:rate=15", "-filter_complex", "overlay=x=60*n:y=200:shortest=1", "-frames:v", "20",
         "-c:v", "libx264" if codec == "h264" else "libx265", "-preset", "ultrafast", "-pix_fmt", "yuv420p", "-bf", "0",
         *(["-x265-params", "log-level=error"] if codec == "h265" else ["-x264-params", "aud=1"]),
         "-f", "h264" if codec == "h264" else "hevc", "-"], check=True, capture_output=True).stdout
    if codec == "h264":
        marker = b"\0\0\0\1\x09"
        pictures = [marker + part for part in raw.split(marker)[1:]]
    else:
        parts = raw.split(b"\0\0\1")
        pictures, head = [], b""
        for part in parts[1:]:
            unit = b"\0\0\1" + part
            head += unit
            if (part[0] >> 1) & 0x3F < 32:
                pictures.append(head)
                head = b""
    assert len(pictures) == 20
    feed = BoxFeed(None, ASPECT)
    for number, data in enumerate(pictures[:10]):
        feed.take(Picture(number == 0, b"", codec, data), number * 66)
    rect = (600 / 1536,  # ffmpeg's overlay counts from one
            200 / 576, 60 / 1536, 120 / 576)
    jpeg = await crop(Shot(1, codec, tuple(feed.group), rect, 0), ASPECT)
    width, height = jpeg_size(jpeg)
    assert width >= 60 and height >= 120
    (tmp_path / "cut.jpg").write_bytes(jpeg)
    gray = subprocess.run(["ffmpeg", "-nostdin", "-loglevel", "error", "-i", tmp_path / "cut.jpg", "-f", "rawvideo", "-pix_fmt",
                           "gray", "-"], check=True, capture_output=True).stdout
    middle = [gray[(height // 2) * width + x] for x in range(width)]
    white = [x for x, value in enumerate(middle) if value > 128]
    assert abs((white[0] + white[-1]) / 2 - width / 2) <= 3 and 56 <= len(white) <= 64


def test_close_up_comes_from_the_picture_the_box_was_made_for():
    """A Duo Floodlight's boxes trail its video by three pictures: close-ups showed where someone had been."""
    def video(late, count):
        feed = BoxFeed(None, ASPECT, late=late)
        for number in range(count):  # a key picture every five
            feed.take(Picture(number % 5 == 0, b"", "h264", bytes([number])), number * 66)
        return [data[0] for data in feed._boxed_video()]

    assert video(0, 9) == [5, 6, 7, 8]
    assert video(3, 9) == [5]
    assert video(3, 8) == [0, 1, 2, 3, 4]  # the end of the group before
    assert video(3, 6) == [0, 1, 2]
    assert video(3, 3) == []  # not that far back yet
