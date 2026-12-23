import asyncio
import json
import logging
import os
import struct
import subprocess

import pytest
from extflv import parse

from reolink_protect_camera_bridge import config, hevc, identity, profiles, redact, tlv
from reolink_protect_camera_bridge.adoption_token import read_token
from reolink_protect_camera_bridge.avclient import MAX_MESSAGE, parse_message
from reolink_protect_camera_bridge.config import ConfigError, StreamOverride
from reolink_protect_camera_bridge.feed import Feed, TsJoiner
from reolink_protect_camera_bridge.flv import FlvRewriter, Tag, build_tag
from reolink_protect_camera_bridge.probe import ProbeError, StreamInfo, camera_script, keyframe_interval, parse_probe
from reolink_protect_camera_bridge.settings import CHANNELS, Settings, stream_requests
from reolink_protect_camera_bridge.stream import Source, StreamManager, parse_destination

NASTY = "a@b/c:d#e?f%g$h&i!j+k'l\"m\\n"
MAIN, SUB = StreamInfo("h265", 4608, 1728, 20, True), StreamInfo("h264", 1536, 576, 10, True)


@pytest.fixture(autouse=True)
def forget_secrets():
    yield
    redact._secrets.clear()


def raw_config(tmp_path, **extra):
    (tmp_path / "pw").write_text(NASTY + "\n")
    return {"name": "Test", "bind_ip": "192.0.2.10", "controller": "192.0.2.1",
            "camera": {"host": "192.0.2.20", "main_path": "Preview_01_main", "sub_path": "/Preview_01_sub",
                       "username": "us er@x", "password_file": str(tmp_path / "pw")}, **extra}


# --- config and redaction

def test_camera_differences_are_settings(tmp_path):
    raw = raw_config(tmp_path)
    cfg = config.parse(raw)
    assert (cfg.updates_per_second, cfg.event_hold_s, cfg.audio, cfg.boxes_late) == (3, 15, "auto", 0)
    raw["camera"] |= {"updates_per_second": 5, "event_hold_s": 30, "audio": "none", "boxes_late": 3}
    cfg = config.parse(raw)
    assert (cfg.updates_per_second, cfg.event_hold_s, cfg.audio, cfg.boxes_late) == (5, 30, "none", 3)
    for name, wrong in (("updates_per_second", 0), ("updates_per_second", True), ("event_hold_s", "long"),
                        ("event_hold_s", 1000), ("boxes_late", 16), ("audio", "loud"), ("audio", None)):
        with pytest.raises(ConfigError, match=name):
            config.parse(raw | {"camera": raw["camera"] | {name: wrong}})


def test_password_is_taken_as_typed_and_encoded(tmp_path):
    cfg = config.parse(raw_config(tmp_path))
    assert cfg.main_url == ("rtsp://us%20er%40x:a%40b%2Fc%3Ad%23e%3Ff%25g%24h%26i%21j%2Bk%27l%22m%5Cn"
                            "@192.0.2.20:554/Preview_01_main")
    assert cfg.sub_url.endswith("@192.0.2.20:554/Preview_01_sub")
    assert NASTY not in repr(cfg) and "a%40b" not in repr(cfg)


@pytest.mark.parametrize("change", [
    {"adoption": {"mode": "auto"}}, {"adoption": {"mode": "discover"}, "bind_ip": None}, {"announce_port": 10001},
    {"controller": None}, {"controller": "0.0.0.0"}, {"bind_ip": "0.0.0.0"}, {"typo": 1}, {"firmware": "v5"},
    {"camera": {"type": "generic", "host": "rtsp://u:p@h", "main_path": "x"}}, {"camera": {"type": "generic", "host": "h"}},
    {"camera": {"type": "generic", "host": "h", "main_path": "x", "username": "u"}},
    {"camera": {"type": "generic", "host": "h", "main_path": "x"}, "reencode_sub_h265": True},
    {"console": {"fingerprints": {7442: "abcd"}}},
])
def test_bad_config_is_refused(tmp_path, change):
    with pytest.raises(ConfigError):
        config.parse({**raw_config(tmp_path), **change})


def test_redaction_covers_raw_encoded_tokens_and_tracebacks(tmp_path):
    cfg = config.parse(raw_config(tmp_path))
    formatter = redact.RedactingFormatter("%(message)s")
    try:
        raise OSError(f"cannot open {cfg.main_url} with {NASTY}")
    except OSError as exc:
        record = logging.LogRecord("x", 40, "", 0, "wss://h/ws?token=SECRET1 %s", (exc,), (OSError, exc, exc.__traceback__))
    text = formatter.format(record)
    for secret in (NASTY, "a%40b", "c%3Ad", "SECRET1", "us%20er"):
        assert secret not in text


def test_error_is_redacted_before_it_is_cut(tmp_path):
    config.parse(raw_config(tmp_path))
    for limit in range(1, 60):
        assert "m\\n" not in redact.error_tail(f"{NASTY} failed".encode(), limit)


def test_unregistered_password_with_slash_and_at_is_still_redacted():
    assert redact.redact("rtsp://u:p/a@ss@h:554/x failed") == "rtsp://***@h:554/x failed"


def test_token_mode_is_the_default_and_needs_no_address(tmp_path):
    cfg = config.parse({**raw_config(tmp_path), "bind_ip": None})
    assert str(cfg.token_file) == "/run/secrets/adoption_token" and cfg.bind_ip is None
    assert config.parse({**raw_config(tmp_path), "adoption": {"mode": "discover"}}).token_file is None


def test_adoption_token_file(tmp_path):
    file = tmp_path / "token"
    assert read_token(file) is None
    for text, token in (("abc123\n", "abc123"), ('{"mgmt": {"token": "abc123"}}', "abc123"), ("\n", None)):
        file.write_text(text)
        assert read_token(file) == token
    assert "abc123" not in redact.redact("got abc123")
    for bad in ("{}", '{"mgmt": 5}', '{"mgmt": {"token": 5}}', "two words", "<html>\nlogin", "x" * 5000):
        file.write_text(bad)
        with pytest.raises(ValueError, match="token"):
            read_token(file)


# --- probing

def probe_data(**video):
    return {"streams": [{"codec_type": "audio"}, {"codec_type": "video", "codec_name": "hevc", "width": 4608,
                                                  "height": 1728, "avg_frame_rate": "20/1", **video}]}


def test_probe_reads_everything_from_the_stream():
    assert parse_probe(probe_data()) == StreamInfo("h265", 4608, 1728, 20, True)
    assert parse_probe(probe_data(avg_frame_rate="0/0", r_frame_rate="30000/1001")).fps == 30


def test_audio_is_copied_only_if_protect_can_use_it():
    def audio(**fields):
        data = probe_data()
        data["streams"] = [s for s in data["streams"] if s["codec_type"] == "video"] + [
            {"codec_type": "audio", "codec_name": "aac", "profile": "LC", "sample_rate": "16000", "channels": 1} | fields]
        return parse_probe(data)

    fits = audio()
    assert fits.has_audio and fits.audio_fits
    for other in ({"sample_rate": "8000"}, {"channels": 2}, {"profile": "HE-AAC"}, {"codec_name": "pcm_alaw"}):
        assert audio(**other).has_audio and not audio(**other).audio_fits
    source = Source("rtsp://x/m", fits, "rtsp://x/s", audio(sample_rate="8000"))
    assert "-ar" not in source.main_feed.command() and "-ar" in source.sub_feed.command(), "each stream on its own"
    assert "-copyinkf:a" in source.main_feed.command(), "or a camera that marks no keyframes ends up silent"
    assert Source("rtsp://x/m", fits, audio="convert").main_feed.audio == "convert"
    silent = Source("rtsp://x/m", fits, audio="none")
    assert not silent.has_audio and "-an" in silent.main_feed.command() and "0:a:0?" not in silent.main_feed.command()


def test_probe_refuses_incomplete_streams_unless_overridden():
    broken = probe_data(avg_frame_rate="0/0", r_frame_rate="90000/1")
    with pytest.raises(ProbeError, match="overrides"):
        parse_probe(broken)
    assert parse_probe(broken, StreamOverride(fps=15)).fps == 15
    with pytest.raises(ProbeError, match="unsupported"):
        parse_probe(probe_data(codec_name="mjpeg"))
    with pytest.raises(ProbeError, match="no video"):
        parse_probe({})


def test_keyframe_interval():
    packets = [{"codec_type": "video", "pts_time": str(t), "flags": "K__" if t % 4 == 0 else "___"} for t in range(9)]
    assert keyframe_interval(packets) == 4.0
    assert keyframe_interval(packets[:3]) is None


# --- profiles, identity, settings

@pytest.mark.parametrize(("name", "sysid", "model"), [("uvc-g5-pro", 0xA598, "UVC G5 Pro"),
                                                     ("uvc-g6-180", 0xA60D, "UVC G6 180"),
                                                     ("uvc-g3-pro", 0xA532, "UVC G3 Pro")])
def test_profiles_load_and_encode(name, sysid, model):
    profile = profiles.load(name)
    packet = tlv.decode(tlv.encode(0, profile.discovery_fields(mac=bytes(6), ip=bytes(4), uptime=1, hostname="n",
                                                               adopted=False, guid="g")))
    assert packet.get(tlv.T.SYSID) == sysid.to_bytes(2, "little")
    assert packet.get(tlv.T.PLATFORM) == model.encode()
    assert packet.get(tlv.T.DEFAULT) == b"\x01"
    assert profile.full_firmware.startswith(f"UVC.{'S2L' if name == 'uvc-g3-pro' else 'SAV' + profile.platform[3:]}.v{profile.firmware}.67.")


def test_firmware_is_the_newest_of_the_setting_and_what_protect_installed(tmp_path):
    ident = identity.load_or_create(tmp_path / "s")
    g5, g3 = profiles.load("uvc-g5-pro"), profiles.load("uvc-g3-pro")
    assert ident.firmware_for(g5, None) == g5.firmware
    assert ident.firmware_for(g5, "5.6.29") == "5.6.29"
    ident.firmware = "5.6.29"  # no model noted with it
    assert ident.firmware_for(g5, "5.5.45") == "5.6.29"  # or Protect would send the same update after every restart
    assert ident.firmware_for(g5, "5.10.0") == "5.10.0"
    ident.firmware_model = "uvc-g5-pro"
    assert ident.firmware_for(g5, None) == "5.6.29"
    assert ident.firmware_for(g3, None) == g3.firmware  # another model's version means nothing here


def test_identity_is_stable_and_private(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o755)
    first = identity.load_or_create(state)
    assert first.mac.startswith("28704E") and len(first.mac) == 12 and first.mac.upper() == first.mac
    assert identity.load_or_create(state).mac == first.mac
    assert os.stat(state).st_mode & 0o777 == 0o700
    assert os.stat(state / "identity.json").st_mode & 0o777 == 0o600


def test_factory_login_stops_working_after_adoption(tmp_path):
    ident = identity.load_or_create(tmp_path / "s")
    assert ident.check_password("ui", "ui") and not ident.check_password("ui", None)
    ident.set_password("new", "secret")
    ident.adopted = True
    assert ident.check_password("new", "secret") and not ident.check_password("ui", "ui")


def make_settings():
    return Settings(mac="28704E000001", name="Cam", has_audio=True, streams={"video1": MAIN, "video2": SUB, "video3": SUB})


def test_settings_report_the_probed_streams():
    reply = make_settings().merge("ChangeVideoSettings", {})
    video = reply["video"]
    assert [(video[c]["type"], video[c]["width"], video[c]["height"], video[c]["fps"]) for c in CHANNELS] == [
        ("h265", 4608, 1728, 20), ("h264", 1536, 576, 10), ("h264", 1536, 576, 10)]
    assert video["video1"]["avSerializer"]["parameters"]["streamName"] == "28704E000001_0"
    assert "video4" not in video and "{MAC}" not in json.dumps(reply)


def test_protect_cannot_change_stream_facts_or_delete_sections():
    settings = make_settings()
    settings.merge("ChangeVideoSettings", {"video": None})
    settings.merge("ChangeVideoSettings", {"video": {"video1": None, "video2": 7}})
    video = settings.merge("ChangeVideoSettings", {"video": {"hallwayMode": 1, "video1": {
        "type": "h264", "width": 3840, "height": 1440, "bitRateVbrMax": 5}}})["video"]
    assert (video["video1"]["type"], video["video1"]["width"], video["hallwayMode"]) == ("h265", 4608, 0)
    assert video["video1"]["bitRateVbrMax"] == 5 and video["video2"]["width"] == 1536


def test_mismatched_requests_are_logged_once(caplog):
    source = Source("rtsp://x/m", MAIN, "rtsp://x/s", SUB)
    streams = StreamManager(source, controller="192.0.2.1", port=7550, source_ip="127.0.0.1")
    ask = stream_requests({"video": {"video1": {"type": "h264", "width": 3840}, "video2": {"type": "h264"}, "video3": None}})
    for _ in range(3):
        streams.note_requests(ask)
    assert len(caplog.records) == 1 and "still sending h265 4608x1728" in caplog.text
    assert stream_requests({"video": None}) == {}


# --- destinations and commands

@pytest.mark.parametrize("dest", [
    "tcp://192.0.2.9:7550", "tcp://192.0.2.1:22", "tcp://192.0.2.1", "http://192.0.2.1:7550", "file:///dev/null",
    "tcp://127.0.0.1:7448", "tcp://192.0.2.1:99999", "tcp://192.0.2.1@192.0.2.9:7550", "", None, 5, "tcp://[x:7550"])
def test_other_destinations_are_refused(dest):
    assert parse_destination(dest, "192.0.2.1", 7550) is None


def test_controller_destination_is_accepted():
    assert parse_destination("tcp://192.0.2.1:7550?retryInterval=1", "192.0.2.1", 7550) == ("192.0.2.1", 7550)


def test_main_is_never_encoded():
    source = Source("rtsp://x/m", MAIN, "rtsp://x/s", SUB, reencode_sub_h265=True)
    assert "libx265" not in source.command("video1") and "-vf" not in source.command("video1")
    assert "libx265" in source.command("video2") and source.info_for("video3").codec == "h265"
    alone = Source("rtsp://x/m", MAIN, reencode_sub_h265=True)
    assert "libx265" not in alone.command("video2")
    assert alone.feed_for("video1") is alone.feed_for("video3")


def test_a_stream_starts_even_if_its_audio_comes_a_little_later():
    """At a high bitrate, ffmpeg used to give up looking before the first audio, and the stream failed to start."""
    feed = subprocess.run(
        ["ffmpeg", "-nostdin", "-loglevel", "error", "-f", "lavfi", "-i", "nullsrc=size=1280x720:rate=15:duration=4,"
         "geq=random(1)*255:128:128", "-itsoffset", "0.7", "-f", "lavfi", "-i", "sine=sample_rate=16000:duration=3",
         "-c:v", "libx264", "-preset", "ultrafast", "-b:v", "8M", "-g", "15", "-c:a", "aac", "-ac", "1",
         "-pes_payload_size", "0", "-f", "mpegts", "-"], stdout=subprocess.PIPE, check=True).stdout
    source = Source("rtsp://camera/main", MAIN)
    assert "-pes_payload_size" in source.main_feed.command()
    done = subprocess.run(source.command("video1"), input=feed, capture_output=True)
    assert done.returncode == 0 and len(done.stdout) > 1_000_000, done.stderr


def test_uneven_audio_stamps_do_not_speed_up_the_video():
    """A Reolink stamps its audio unevenly. ffmpeg took that for breaks in the clock and moved everything forward."""
    uneven = "setts=ts=N*1024+if(lt(mod(N\\,16)\\,8)\\,3000\\,0)"
    feed = subprocess.run(
        ["ffmpeg", "-nostdin", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc=size=128x96:rate=15:duration=20",
         "-f", "lavfi", "-i", "anoisesrc=sample_rate=16000:duration=20", "-c:v", "libx264", "-preset", "ultrafast",
         "-g", "30", "-c:a", "aac", "-ac", "1", "-b:a", "32k", "-bsf:a", uneven, "-output_ts_offset", "5000",
         "-f", "mpegts", "-"], stdout=subprocess.PIPE, check=True).stdout
    command = Source("rtsp://camera/main", MAIN).command("video1")
    flv = subprocess.run(command, input=feed, stdout=subprocess.PIPE, check=True).stdout
    stamps, pos = [], 13
    while pos < len(flv):
        if flv[pos] == 9:
            stamps.append(int.from_bytes(flv[pos + 4:pos + 7], "big") | flv[pos + 7] << 24)
        pos += 15 + int.from_bytes(flv[pos + 1:pos + 4], "big")
    pictures = [stamp for stamp in stamps if stamp]
    assert len(pictures) > 290 and pictures[0] < 2000, "a reader that joins late still starts near zero"
    assert 19_500 <= pictures[-1] - pictures[0] <= 20_300


# --- framing

def test_tag_layout():
    tag = build_tag(9, b"abc", 0x01020304)
    assert tag[:11] == bytes([9, 0, 0, 3, 2, 3, 4, 1, 0, 0, 0])
    assert struct.unpack(">IIIq", tag[14:]) == (14, 90000, 0, 0x01020304 * 90)


def plain_flv(*tags):
    out = b"FLV\x01\x05\x00\x00\x00\x09\x00\x00\x00\x00"
    for kind, body, ts in tags:
        size = len(body).to_bytes(3, "big")
        out += bytes([kind]) + size + ts.to_bytes(3, "big") + bytes(4) + body + struct.pack(">I", 11 + len(body))
    return out


def hvcc(vps, sps, pps):
    out = bytes(22) + b"\x03"
    for kind, unit in ((32, vps), (33, sps), (34, pps)):
        out += bytes([kind, 0, 1]) + len(unit).to_bytes(2, "big") + unit
    return out


def test_h265_framing_byte_by_byte_and_in_any_slicing():
    nal = b"\x00\x00\x00\x03\x26\x01\xaa"
    data = plain_flv((18, b"\x02\x00\x0aonMetaData", 0), (9, b"\x90hvc1" + hvcc(b"V", b"SS", b"PPP"), 0),
                     (9, b"\x93hvc1" + nal, 50), (9, b"\xa1hvc1\x00\x00\x07" + nal, 100), (8, b"\xaf\x01x", 100))
    whole = FlvRewriter(Tag("MAC_0", 0, 1, True), now=lambda: 1000.0, steady=lambda: 1.0).feed(data)
    rewriter = FlvRewriter(Tag("MAC_0", 0, 1, True), now=lambda: 1000.0, steady=lambda: 1.0)
    assert b"".join(rewriter.feed(data[i:i + 1]) for i in range(len(data))) == whole
    tags = parse(whole)
    assert [t.kind for t in tags] == [18, 18, 9, 9, 9, 8]
    assert tags[0].body[13] == 0x03 and b"MAC_0" in tags[0].body and b"onClockSync" in tags[1].body
    assert [t.body for t in tags[2:5]] == [b"\x68\x01\x00\x01V\x00\x02SS\x00\x03PPP", b"\x18\x01\x00\x00\x00" + nal,
                                           b"\x28\x01\x00\x00\x07" + nal]
    assert tags[3].clock == (90000, 0, 4500) and tags[5].clock == (16000, 0, 1600)


def test_oversized_parameter_set_does_not_raise():
    huge = b"\x40" + bytes(70000)
    body = b"\x93hvc1" + len(huge).to_bytes(4, "big") + huge
    for kind in (b"\x42\x01", b"\x44\x01"):
        body += b"\x00\x00\x00\x02" + kind
    assert len(hevc.transform_video(body, {})) == 1  # the frame, without a config tag


def test_malformed_transport_stream_does_not_raise():
    joiner = TsJoiner()
    for pid in (0, 5):
        for control in range(4):
            for fill in (0x00, 0x02, 0xFF):
                joiner.pmt_pid = 5
                joiner.packets(bytes([0x47, 0, pid, control << 4]) + bytes([fill]) * 184)
    assert joiner.packets(b"\x00" * 1000) == (b"", [])


# --- control messages

def test_only_json_objects_are_messages():
    import zlib
    assert parse_message('{"a":1}') == {"a": 1}
    assert parse_message(zlib.compress(b'{"a":1}')) == {"a": 1}
    for bad in ("[1]", "null", "7", "{", b"\x78\x9cxx", b"\xff\xfe"):
        assert parse_message(bad) is None
    assert parse_message(zlib.compress(b" " * (MAX_MESSAGE + 10) + b"{}")) is None


async def test_reader_queue_overflow_ends_the_reader():
    from reolink_protect_camera_bridge.feed import QUEUE_CHUNKS, Feed
    feed = Feed("rtsp://x", "main")
    queue = asyncio.Queue(maxsize=QUEUE_CHUNKS)
    feed.readers.add(queue)
    for _ in range(QUEUE_CHUNKS + 1):
        feed._deliver(b"x", {})
    assert queue.get_nowait() is None and queue not in feed.readers


def test_camera_login_goes_to_stdin_only():
    url = "rtsp://viewer:p%40ss%27@192.0.2.20:554/main"
    feed = Feed(url, "main")
    assert not any("rtsp://" in arg or "viewer" in arg for arg in feed.command())
    assert f"file '{url}'".encode() in camera_script(url)
    for bad in ("rtsp://h/a'b", "rtsp://h/a b", "rtsp://h/a\nfile x", "rtsp://h/a\\b"):
        with pytest.raises(ValueError, match="percent-encoded"):
            camera_script(bad)


def test_empty_audio_header_is_left_out():
    def plain(kind, body):
        return bytes([kind]) + len(body).to_bytes(3, "big") + bytes(7) + body + (11 + len(body)).to_bytes(4, "big")

    header, frame = b"\xaf\x00\x14\x08", b"\xaf\x01\x21\x10"
    stream = b"FLV\x01\x05\x00\x00\x00\x09" + bytes(4) + b"".join(plain(8, b) for b in (b"\xaf\x00", header, frame))
    out = FlvRewriter(Tag("x", 0, 1, True)).feed(stream)
    assert [t.body for t in parse(out) if t.kind == 8] == [header, frame]


def test_a_zone_deleted_in_protect_is_gone():
    from reolink_protect_camera_bridge import settings as module

    kept = module.Settings.__new__(module.Settings)
    kept.sections = {"ChangeSmartDetectSettings": {"enable": True, "zones": {"1": {"level": 50}, "2": {"level": 50}}}}
    assert kept.merge("ChangeSmartDetectSettings", {"zones": {"2": {"level": 60}}}) == {
        "enable": True, "zones": {"2": {"level": 60}}}
    assert kept.merge("ChangeSmartDetectSettings", {"zones": None})["zones"] == {"2": {"level": 60}}
