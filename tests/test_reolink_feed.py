"""Video and sound from a Reolink's own protocol, packed as MPEG-TS."""

import asyncio
import logging
import shutil
import subprocess

import pytest
from test_baichuan import PASSWORD, FakeReolink

from reolink_protect_camera_bridge import config, stream
from reolink_protect_camera_bridge.baichuan import BaichuanClient, BaichuanError, Picture, Sound
from reolink_protect_camera_bridge.feed import Feed, TsJoiner
from reolink_protect_camera_bridge.flv import AUDIO, VIDEO, FlvRewriter, Tag
from reolink_protect_camera_bridge.probe import StreamInfo
from reolink_protect_camera_bridge.reolink_feed import ReolinkFeed
from reolink_protect_camera_bridge.tsmux import AUDIO_PID, VIDEO_PID, TsMuxer, adts_frames

STEP = 66_667


def sound(size=100, rate=8, channels=1):
    """One AAC frame; rate 8 is 16 kHz."""
    size += 7
    return bytes([0xFF, 0xF1, 0x40 | rate << 2 | channels >> 2, (channels & 3) << 6 | size >> 11, size >> 3 & 0xFF,
                  (size & 7) << 5 | 0x1F, 0xFC]) + bytes(size - 7)


def unpack(packets):
    """(pid, time in us, content) of everything in a TS stream; checks the packets and their counters."""
    assert len(packets) % 188 == 0
    found, counters = [], {}
    for at in range(0, len(packets), 188):
        packet = packets[at:at + 188]
        assert packet[0] == 0x47
        pid, control = (packet[1] & 0x1F) << 8 | packet[2], packet[3]
        assert counters.get(pid, control - 1 & 15) == control - 1 & 15
        counters[pid] = control & 15
        body = packet[5 + packet[4]:] if control & 0x20 else packet[4:]
        if pid not in (VIDEO_PID, AUDIO_PID):
            continue
        if packet[1] & 0x40:
            t = body[9:14]
            ticks = (t[0] >> 1 & 7) << 30 | t[1] << 22 | t[2] >> 1 << 15 | t[3] << 7 | t[4] >> 1
            length = int.from_bytes(body[4:6], "big")
            found.append([pid, ticks * 100 / 9, body[14:], length])
        else:
            found[-1][2] += body
    for _, _, content, length in found:
        assert length in (0, len(content) + 8)
    return [tuple(f[:3]) for f in found]


def test_every_size_survives():
    muxer, sent, packets = TsMuxer(None), [], b""
    for n, size in enumerate([*range(1, 400), 65526, 65527, 65528, 900_000]):
        sent.append(bytes([n % 255 + 1]) * size)
        packets += muxer.pack(Picture(n % 40 == 0, b"", "h265", sent[-1], n * STEP), 0)
    assert [content for _, _, content in unpack(packets)] == sent
    joiner = TsJoiner()
    assert sum(map(joiner.keyframe, joiner.packets(packets)[1])) == 11, "readers can start at each key picture"


def times(muxer, media):
    return [(pid, round(us)) for pid, us, _ in unpack(b"".join(muxer.pack(m, at) for m, at in media))]


def test_times_follow_the_cameras_clock():
    pictures = [(True, 0xFFFFFFFF - 10_000, 5.0), (False, 56_666, 5.5),  # its 32 bits start again
                (False, 3_000_000_000, 5.7),  # its clock was set: 0.2 s passed here
                (False, 3_000_066_667, 9.0)]  # held up on the way
    got = times(TsMuxer(None), [(Picture(k, b"", "h264", b"x", s), at) for k, s, at in pictures])
    steps = [b[1] - a[1] for a, b in zip(got, got[1:], strict=False)]
    assert steps == pytest.approx([STEP, 200_000, STEP], abs=25)


def test_nothing_before_the_first_key_picture():
    muxer = TsMuxer(16000)
    assert muxer.pack(Picture(False, b"", "h264", b"x", 1), 0) == muxer.pack(Sound(sound()), 0) == b""
    assert muxer.pack(Picture(True, b"", "mjpeg", b"x", 1), 0) == b""
    assert muxer.pack(Picture(True, b"", "h264", b"x", 1), 0)


def test_sound_stays_with_the_video():
    """Sound that is 1% off, stops for 5 s and then comes too fast."""
    muxer, media, due = TsMuxer(16000), [], 0.0
    for n in range(3000):
        media.append((Picture(n % 30 == 0, b"", "h264", b"x", n * STEP & 0xFFFFFFFF), n / 15))
        while due < n / 15:
            due += 0.0646 if n < 2500 else 0.030
            if not 1000 <= n < 1075:
                media.append((Sound(sound()), due))
    got, video, previous = times(muxer, media), 0, -1
    off = []
    for pid, us in got:
        if pid == VIDEO_PID:
            video = us
        else:
            assert us > previous
            previous = us
            off.append(abs(us - video))
    assert max(off) < 400_000 and max(off[300:900]) < 150_000


UNUSABLE = (b"", b"\xff", b"adpcm sound", sound(rate=4), sound(channels=2), sound()[:-1], b"\xff\xf1" + bytes(9))


def test_unusable_sound_is_left_out(caplog):
    muxer = TsMuxer(16000)
    assert muxer.pack(Picture(True, b"", "h264", b"x", 1), 0) == b"", "first it waits for sound"
    for n, data in enumerate(UNUSABLE):
        assert muxer.pack(Sound(data), n / 10) == b""
    assert [pid for pid, _, _ in unpack(muxer.pack(Picture(False, b"", "h264", b"y", STEP), 3.1))] == [VIDEO_PID] * 2
    assert len(caplog.records) == 1
    assert len(list(adts_frames(sound() * 3))) == 3


def test_sound_switched_off_or_on_starts_the_stream_again():
    for first, then, named in ((True, False, "sound stopped"), (False, True, "has sound now")):
        muxer, ended = TsMuxer(16000), None
        for n in range(15 * 40):
            at = n / 15
            try:
                muxer.pack(Picture(n % 15 == 0, b"", "h264", b"x", n * STEP), at)
                if (first if at < 20 else then) or at == 5:  # one stray sound changes nothing
                    muxer.pack(Sound(sound()), at)
            except BaichuanError as exc:
                ended = at, str(exc)
                break
        assert ended and 29 < ended[0] < 32 and named in ended[1]


def recording():
    """Four seconds of real H.264 pictures and AAC frames."""
    h264 = subprocess.run(
        ["ffmpeg", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=size=320x240:rate=15:duration=4", "-c:v", "libx264",
         "-preset", "ultrafast", "-tune", "zerolatency", "-g", "15", "-x264-params", "repeat-headers=1", "-f", "h264", "-"],
        capture_output=True, check=True).stdout
    aac = subprocess.run(["ffmpeg", "-loglevel", "error", "-f", "lavfi", "-i", "sine=sample_rate=16000:duration=5",
                          "-c:a", "aac", "-f", "adts", "-"], capture_output=True, check=True).stdout
    starts = [i for i in range(len(h264) - 5) if h264[i:i + 4] == b"\0\0\0\1" and h264[i + 4] & 31 in (1, 7)]
    pictures = [h264[a:b] for a, b in zip(starts, [*starts[1:], len(h264)], strict=True)]
    return ([Picture(data[4] & 31 == 7, b"", "h264", data, n * STEP) for n, data in enumerate(pictures)],
            [Sound(frame) for frame, _, _ in adts_frames(aac)])


@pytest.mark.skipif(not shutil.which("ffmpeg"), reason="needs ffmpeg")
@pytest.mark.parametrize("case", ["sound", "none", "adpcm", "late"])
def test_protect_gets_video_whatever_the_sound_does(case):
    """Through the bridge's own ffmpeg command. The probe found usable sound, but port 9000 may send something else."""
    (pictures, frames), muxer, feed = recording(), TsMuxer(16000), b""
    for n, picture in enumerate(pictures):
        feed += muxer.pack(picture, n / 15)
        if case != "none" and (case != "late" or n > 50):
            feed += muxer.pack(Sound(b"adpcm") if case == "adpcm" else frames[n], n / 15)
    source = stream.Source("rtsp://a/m", StreamInfo("h264", 320, 240, 15, True, 1.0, True))
    out = subprocess.run(source.command("video1"), input=feed, capture_output=True, check=True).stdout
    rewriter, tags, at = FlvRewriter(Tag("x", 0, 1, True)), [], 13
    assert rewriter.feed(out)
    while at < len(out):
        tags.append(out[at])
        at += 15 + int.from_bytes(out[at + 1:at + 4], "big")
    assert tags.count(VIDEO) >= 60 and (tags.count(AUDIO) >= 60) == (case == "sound")


async def test_a_reader_gets_the_cameras_pictures(caplog):
    caplog.set_level(logging.INFO)
    camera = FakeReolink()
    port = await camera.start()
    feed = ReolinkFeed(BaichuanClient("127.0.0.1", port, "viewer", PASSWORD), "sub", sound=False)
    queue = feed.subscribe()
    data = b"".join([await asyncio.wait_for(queue.get(), 5) for _ in range(2)])
    assert [content for _, _, content in unpack(data)] == [b"k" * 3000, b"p" * 50]
    await feed.close()
    await asyncio.sleep(0.05)
    assert camera.commands == [1, 3, 4, 2], "the stream is stopped and the session closed"
    assert PASSWORD not in caplog.text
    camera.server.close()


async def test_refused_logins_end_in_a_long_wait():
    camera = FakeReolink()
    port = await camera.start()
    feed = ReolinkFeed(BaichuanClient("127.0.0.1", port, "viewer", "wrong"), "sub", sound=False)
    waits = []
    for _ in range(3):
        feed.not_before = 0
        assert await asyncio.wait_for(feed.subscribe().get(), 5) is None
        waits.append(feed.not_before - asyncio.get_running_loop().time())
        await asyncio.sleep(0)
    assert waits[0] < 5 and waits[-1] > 250
    camera.server.close()


def test_the_camera_type_sets_the_defaults(tmp_path):
    def read(**camera):
        found = config.parse({"controller": "192.0.2.1", "camera": {"host": "192.0.2.2", "main_path": "Preview_01_main", **camera}})
        return found.reolink_video, found.detections, found.boxes

    with pytest.raises(config.ConfigError, match="a Reolink needs camera.username.*type: generic"):
        read()
    assert read(type="generic") == (False, False, False)
    (tmp_path / "p").write_text("x")
    login = {"username": "u", "password_file": str(tmp_path / "p")}
    assert read(**login) == read(**login, type="reolink") == (True, True, True)
    assert read(**login, video="rtsp") == (False, True, True)
    assert read(**login, boxes="none") == (True, True, False)
    assert read(**login, detections="none") == (True, False, False), "boxes need detections, so they go too"
    assert read(**login, type="generic", detections="onvif") == (False, True, False)
    names = {"person": ["HumanDetect", "FaceDetect"], "animal": ["PetDetect"]}
    parsed = config.parse({"controller": "192.0.2.1", "camera": {"host": "h", "main_path": "Preview_01_main", **login, "event_names": names}})
    assert parsed.event_names == {"HumanDetect": "person", "FaceDetect": "person", "PetDetect": "animal"}
    for wrong in ({"face": ["X"]}, {"person": "X"}, {"person": [1]}, {"person": ["X"], "animal": ["X"]}, ["X"]):
        with pytest.raises(config.ConfigError, match="event_names"):
            read(**login, event_names=wrong)
    assert read(**login | {"main_path": "Preview_02_main", "video": "rtsp"}) == (False, True, True)
    for bad in ({"main_path": "Preview_02_main"}, {"sub_path": "Preview_01_main"}, {"type": "other"}, {"video": "onvif"}, {"audio": "convert"}):
        with pytest.raises(config.ConfigError):
            read(**login, **bad)
    with pytest.raises(config.ConfigError, match="video reolink needs camera.username"):
        read(type="generic", video="reolink")


def test_sound_that_does_not_fit_is_not_announced():
    info = StreamInfo("h265", 64, 64, 15, True, 1.0, audio_fits=False)
    source = stream.Source("rtsp://a/m", info, reolink=lambda: BaichuanClient("h", 1, "a", "b"))
    assert isinstance(source.main_feed, ReolinkFeed) and source.main_feed.audio == "none" and not source.has_audio
    source = stream.Source("rtsp://a/m", info)
    assert type(source.main_feed) is Feed and source.main_feed.audio == "convert" and source.has_audio
