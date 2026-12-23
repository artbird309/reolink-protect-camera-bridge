"""The ONVIF client against a small fake camera."""

import asyncio
import base64
import hashlib
import logging
import re

import pytest
from aiohttp import web

from reolink_protect_camera_bridge import onvif, redact
from reolink_protect_camera_bridge.onvif import OnvifClient, OnvifError, listen, parse_topics, parse_xml

PASSWORD = "p@ss<&>'\"word"


def envelope(body):
    return (f'<?xml version="1.0"?><SOAP-ENV:Envelope xmlns:SOAP-ENV="{onvif.SOAP}" xmlns:wsa5="{onvif.WSA}" '
            f'xmlns:wsnt="{onvif.WSN}" xmlns:tt="{onvif.SCHEMA}" xmlns:tev="{onvif.EVENTS}" xmlns:wstop="{onvif.TOPICS}" '
            f'xmlns:tns1="http://www.onvif.org/ver10/topics"><SOAP-ENV:Body>{body}</SOAP-ENV:Body></SOAP-ENV:Envelope>')


def note(rule, state, operation="Changed", key="State"):
    return (f'<wsnt:NotificationMessage><wsnt:Topic Dialect="x">tns1:RuleEngine/MyRuleDetector/{rule}</wsnt:Topic>'
            f'<wsnt:Message><tt:Message UtcTime="2026-12-22T01:02:03Z" PropertyOperation="{operation}"><tt:Source>'
            f'<tt:SimpleItem Name="Source" Value="000"/></tt:Source><tt:Data><tt:SimpleItem Name="{key}" Value="{state}"/>'
            "</tt:Data></tt:Message></wsnt:Message></wsnt:NotificationMessage>")


class FakeCamera:
    def __init__(self, password=PASSWORD):
        self.password = password
        self.batches = [note("PeopleDetect", "false", "Initialized") + note("VehicleDetect", "true", "Initialized"),
                        note("PeopleDetect", "true") + note("Motion", "true", key="IsMotion"), "", note("PeopleDetect", "false")]
        self.calls = []
        self.fail_once = False

    async def start(self):
        app = web.Application()
        app.router.add_post("/onvif/{rest:.*}", self.answer)
        self.runner = web.AppRunner(app, shutdown_timeout=0.1)
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        return site._server.sockets[0].getsockname()[1]

    def allowed(self, text):
        found = re.search(r"#PasswordDigest\">(.*?)<.*?#Base64Binary\">(.*?)<.*?Created>(.*?)<", text)
        digest, nonce, created = found.groups()
        return base64.b64encode(hashlib.sha1(base64.b64decode(nonce) + created.encode() + self.password.encode()).digest()).decode() == digest

    async def answer(self, request):
        text = await request.text()
        name = re.search(r"<e:Body><(\w+)", text).group(1)
        self.calls.append((name, request.path_qs))
        assert self.password not in text
        if name == "GetSystemDateAndTime":
            return web.Response(text=envelope(
                "<tt:UTCDateTime><tt:Time><tt:Hour>1</tt:Hour><tt:Minute>2</tt:Minute><tt:Second>3</tt:Second></tt:Time>"
                "<tt:Date><tt:Year>2026</tt:Year><tt:Month>12</tt:Month><tt:Day>22</tt:Day></tt:Date></tt:UTCDateTime>"))
        if not self.allowed(text):
            return web.Response(status=400, text=envelope(
                "<SOAP-ENV:Fault><SOAP-ENV:Code><SOAP-ENV:Value>SOAP-ENV:Sender</SOAP-ENV:Value><SOAP-ENV:Subcode>"
                "<SOAP-ENV:Value>ter:NotAuthorized</SOAP-ENV:Value></SOAP-ENV:Subcode></SOAP-ENV:Code><SOAP-ENV:Reason>"
                "<SOAP-ENV:Text>Sender not Authorized</SOAP-ENV:Text></SOAP-ENV:Reason></SOAP-ENV:Fault>"))
        if name == "GetEventProperties":
            return web.Response(text=envelope(
                '<wstop:TopicSet><tns1:RuleEngine><MyRuleDetector><PeopleDetect wstop:topic="true"><tt:MessageDescription/>'
                '</PeopleDetect><VehicleDetect wstop:topic="true"/></MyRuleDetector></tns1:RuleEngine></wstop:TopicSet>'))
        if name == "CreatePullPointSubscription":  # another host in the address must not be followed
            return web.Response(text=envelope("<wsa5:Address>http://192.0.2.99:8000/onvif/sub?Idx=7</wsa5:Address>"))
        if name == "PullMessages":
            if self.fail_once:
                self.fail_once = False
                return web.Response(status=500)
            while not self.batches:
                await asyncio.sleep(0.05)
            return web.Response(text=envelope(f"<tev:PullMessagesResponse>{self.batches.pop(0)}</tev:PullMessagesResponse>"))
        return web.Response(text=envelope(""))


@pytest.fixture
async def camera():
    fake = FakeCamera()
    port = await fake.start()
    yield fake, port
    await fake.runner.cleanup()
    redact._secrets.clear()


async def test_listen_reports_typed_events(camera, caplog):
    caplog.set_level(logging.INFO)
    fake, port = camera
    counts = await listen(OnvifClient("127.0.0.1", port, "viewer", PASSWORD), 1)
    assert counts == {"PeopleDetect": 1, "Motion": 1}, "states that were already on don't count"
    assert "RuleEngine/MyRuleDetector/PeopleDetect, RuleEngine/MyRuleDetector/VehicleDetect" in caplog.text
    assert ("PullMessages", "/onvif/sub?Idx=7") in fake.calls
    assert fake.calls[-1][0] == "Unsubscribe", "the camera must not be left with a stale subscription"
    assert PASSWORD not in caplog.text


async def test_failure_subscribes_again(camera, monkeypatch):
    fake, port = camera
    fake.fail_once = True
    sleep = asyncio.sleep
    monkeypatch.setattr(onvif.asyncio, "sleep", lambda s: sleep(0.01 if s == 5 else s))
    assert (await listen(OnvifClient("127.0.0.1", port, "viewer", PASSWORD), 1))["PeopleDetect"] == 1
    assert [name for name, _ in fake.calls].count("CreatePullPointSubscription") == 2


async def test_wrong_password_is_a_clear_error(camera):
    _, port = camera
    async with OnvifClient("127.0.0.1", port, "viewer", "wrong") as client:
        with pytest.raises(OnvifError, match="NotAuthorized: Sender not Authorized"):
            await client.topics()


def test_hostile_or_empty_xml():
    with pytest.raises(OnvifError, match="document type"):
        parse_xml(b'<!DOCTYPE x [<!ENTITY a "b">]><x/>')
    with pytest.raises(OnvifError, match="not XML"):
        parse_xml(b"<html>")
    assert parse_topics(parse_xml(b"<x/>")) == []
