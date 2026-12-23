"""The camera's own detections over ONVIF: a pull-point subscription, so the camera never has to connect to us.

Request details that Reolink needs (addresses, actions) follow starkillerOG/reolink_aio; no code is copied.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import logging
import os
import time
from collections.abc import AsyncGenerator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Self
from urllib.parse import urlsplit
from xml.etree import ElementTree
from xml.parsers import expat
from xml.sax.saxutils import escape

import aiohttp

from .retry import LoginGuard

LOG = logging.getLogger(__name__)
SOAP = "http://www.w3.org/2003/05/soap-envelope"
WSA = "http://www.w3.org/2005/08/addressing"
WSN = "http://docs.oasis-open.org/wsn/b-2"
EVENTS = "http://www.onvif.org/ver10/events/wsdl"
SCHEMA = "http://www.onvif.org/ver10/schema"
DEVICE = "http://www.onvif.org/ver10/device/wsdl"
TOPICS = "http://docs.oasis-open.org/wsn/t-1"
WSS = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-"
SUBSCRIPTION_ACTION = "http://docs.oasis-open.org/wsn/bw-2/SubscriptionManager/"
LEASE_S = 300  # how long the camera keeps the subscription without hearing from us
PULL_S = 20  # the camera answers at once when something happens, or after this long with nothing
MAX_REPLY = 1 << 20


class OnvifError(RuntimeError):
    pass


class OnvifLoginError(OnvifError):
    pass


@dataclass(frozen=True)
class Event:
    topic: str  # for example RuleEngine/MyRuleDetector/PeopleDetect, without namespace prefixes
    operation: str  # Initialized (the state when we subscribed), Changed or Deleted
    source: dict[str, str]
    data: dict[str, str]

    @property
    def rule(self) -> str:
        return self.topic.rsplit("/", 1)[-1]

    @property
    def active(self) -> bool | None:
        """The on/off state, or None if the message has none."""
        if self.operation == "Deleted":
            return False
        value = self.data.get("State", self.data.get("IsMotion"))
        return None if value is None else value.lower() in ("true", "1")


def parse_xml(raw: bytes) -> ElementTree.Element:
    def refuse(*_: object) -> None:
        raise OnvifError("the camera sent a document type declaration; refused")

    try:
        first = expat.ParserCreate()  # a first pass, because it could be in any encoding
        first.StartDoctypeDeclHandler = refuse
        first.Parse(raw, True)
        return ElementTree.fromstring(raw)
    except (ElementTree.ParseError, expat.ExpatError, LookupError, ValueError) as exc:
        raise OnvifError(f"the camera's answer is not XML: {exc}") from None


def _items(parent: ElementTree.Element | None) -> dict[str, str]:
    if parent is None:
        return {}
    return {item.get("Name", ""): item.get("Value", "") for item in parent.iter(f"{{{SCHEMA}}}SimpleItem")}


def parse_events(root: ElementTree.Element) -> list[Event]:
    found = []
    for note in root.iter(f"{{{WSN}}}NotificationMessage"):
        topic = "".join(note.findtext(f"{{{WSN}}}Topic", "").split())
        message = note.find(f".//{{{SCHEMA}}}Message")
        if not topic or message is None:
            continue
        found.append(Event("/".join(part.rsplit(":", 1)[-1] for part in topic.split("/")),
                           message.get("PropertyOperation", ""), _items(message.find(f"{{{SCHEMA}}}Source")),
                           _items(message.find(f"{{{SCHEMA}}}Data"))))
    return found


def parse_topics(root: ElementTree.Element) -> list[str]:
    """Every topic the camera says it can send, from GetEventProperties."""
    found = []

    def walk(node: ElementTree.Element, path: list[str]) -> None:
        for child in node:
            name = child.tag.rsplit("}", 1)[-1]
            if any(key.rsplit("}", 1)[-1] == "topic" and value in ("true", "1") for key, value in child.attrib.items()):
                found.append("/".join([*path, name]))
            if name != "MessageDescription":
                walk(child, [*path, name])

    for topics in root.iter(f"{{{TOPICS}}}TopicSet"):
        walk(topics, [])
    return found


class OnvifClient:
    def __init__(self, host: str, port: int, username: str, password: str) -> None:
        self.host, self.port, self.username, self._password = host, port, username, password
        self.clock_offset = timedelta()  # camera clock minus ours: logins carry a timestamp the camera checks

    async def __aenter__(self) -> Self:
        self.http = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=PULL_S + 15))
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.http.close()

    def _login(self) -> str:
        """WS-Security digest: the password itself is never sent."""
        nonce = os.urandom(16)
        created = (datetime.now(UTC) + self.clock_offset).strftime("%Y-%m-%dT%H:%M:%SZ")
        digest = hashlib.sha1(nonce + created.encode() + self._password.encode(), usedforsecurity=False).digest()
        return (f'<s:Security xmlns:s="{WSS}wssecurity-secext-1.0.xsd" xmlns:u="{WSS}wssecurity-utility-1.0.xsd" '
                f'e:mustUnderstand="true"><s:UsernameToken><s:Username>{escape(self.username)}</s:Username>'
                f'<s:Password Type="{WSS}username-token-profile-1.0#PasswordDigest">{base64.b64encode(digest).decode()}'
                f'</s:Password><s:Nonce EncodingType="{WSS}soap-message-security-1.0#Base64Binary">'
                f"{base64.b64encode(nonce).decode()}</s:Nonce><u:Created>{created}</u:Created></s:UsernameToken></s:Security>")

    async def call(self, path: str, action: str, body: str, *, login: bool = True, to: str = "") -> ElementTree.Element:
        header = (f"<a:Action>{action}</a:Action>" + (f"<a:To>{escape(to)}</a:To>" if to else "")
                  + (self._login() if login else ""))
        envelope = (f'<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e="{SOAP}" xmlns:a="{WSA}">'
                    f"<e:Header>{header}</e:Header><e:Body>{body}</e:Body></e:Envelope>")
        headers = {"Content-Type": f'application/soap+xml; charset=utf-8; action="{action}"'}
        async with self.http.post(f"http://{self.host}:{self.port}{path}", data=envelope.encode(), headers=headers,
                                  allow_redirects=False) as reply:
            raw = b""
            async for chunk in reply.content.iter_chunked(65536):
                raw += chunk
                if len(raw) > MAX_REPLY:
                    raise OnvifError("the camera's answer is too large")
        if reply.status == 401:
            raise OnvifLoginError("HTTP 401: the camera refused the login")
        if not raw:
            raise OnvifError(f"HTTP {reply.status} with an empty answer")
        root = parse_xml(raw)
        if (fault := root.find(f".//{{{SOAP}}}Fault")) is not None:
            codes = [(c.text or "").strip().rsplit(":", 1)[-1] for c in fault.iter(f"{{{SOAP}}}Value")]
            reason = "".join(fault.findtext(f".//{{{SOAP}}}Text", "").split("\n")).strip()
            kind = OnvifLoginError if "NotAuthorized" in codes else OnvifError
            raise kind(f"HTTP {reply.status}, {'/'.join(codes)}: {reason}")
        if reply.status != 200:
            raise OnvifError(f"HTTP {reply.status}")
        return root

    async def sync_clock(self) -> None:
        root = await self.call("/onvif/device_service", f"{DEVICE}/GetSystemDateAndTime",
                               f'<GetSystemDateAndTime xmlns="{DEVICE}"/>', login=False)
        utc = root.find(f".//{{{SCHEMA}}}UTCDateTime")
        if utc is None:
            return
        try:
            numbers = [int(utc.findtext(f".//{{{SCHEMA}}}{name}", "0")) for name in
                       ("Year", "Month", "Day", "Hour", "Minute", "Second")]
            self.clock_offset = datetime(*numbers, tzinfo=UTC) - datetime.now(UTC)
        except (ValueError, OverflowError):
            raise OnvifError("the camera's clock makes no sense") from None

    async def topics(self) -> list[str]:
        return parse_topics(await self.call("/onvif/event_service", f"{EVENTS}/EventPortType/GetEventPropertiesRequest",
                                            f'<GetEventProperties xmlns="{EVENTS}"/>'))

    async def events(self) -> AsyncGenerator[Event, None]:
        """Subscribes and yields events until something fails. The subscription is dropped again at the end."""
        root = await self.call("/onvif/event_service", f"{EVENTS}/EventPortType/CreatePullPointSubscriptionRequest",
                               f'<CreatePullPointSubscription xmlns="{EVENTS}"><InitialTerminationTime>PT{LEASE_S}S'
                               "</InitialTerminationTime></CreatePullPointSubscription>")
        address = root.findtext(f".//{{{WSA}}}Address", "").strip()
        parts = urlsplit(address)  # only its path is used: we keep talking to the configured camera
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        if not path.startswith("/"):
            raise OnvifError("the camera gave no subscription address")
        renewed = time.monotonic()
        try:
            while True:
                asked = time.monotonic()
                reply = await self.call(path, f"{EVENTS}/PullPointSubscription/PullMessagesRequest",
                                        f'<PullMessages xmlns="{EVENTS}"><Timeout>PT{PULL_S}S</Timeout>'
                                        "<MessageLimit>100</MessageLimit></PullMessages>", to=address)
                events = parse_events(reply)
                for event in events:
                    yield event
                if not events and time.monotonic() - asked < 1:
                    await asyncio.sleep(1)  # a camera that doesn't wait for something to happen
                if time.monotonic() - renewed > LEASE_S / 2:
                    renewed = time.monotonic()
                    try:
                        await self.call(path, f"{SUBSCRIPTION_ACTION}RenewRequest",
                                        f'<Renew xmlns="{WSN}"><TerminationTime>PT{LEASE_S}S</TerminationTime></Renew>',
                                        to=address)
                    except OnvifError as exc:  # some cameras renew with every pull; if not, a later pull fails
                        LOG.debug("The camera did not renew the subscription: %s", exc)
        finally:
            with contextlib.suppress(OnvifError, aiohttp.ClientError, TimeoutError):
                async with asyncio.timeout(5):
                    await self.call(path, f"{SUBSCRIPTION_ACTION}UnsubscribeRequest", f'<Unsubscribe xmlns="{WSN}"/>',
                                    to=address)


async def listen(client: OnvifClient, seconds: float) -> dict[str, int]:
    """Logs what the camera reports, for `seconds`. Returns how often each rule switched on."""
    counts: dict[str, int] = {}
    login = LoginGuard()
    async with client:
        await client.sync_clock()
        LOG.info("Camera clock is %+.0f s from ours", client.clock_offset.total_seconds())
        try:
            LOG.info("Topics the camera says it can send: %s", ", ".join(await client.topics()) or "none")
        except OnvifError as exc:
            LOG.warning("The camera won't list its topics: %s", exc)
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(seconds):
                while True:
                    try:
                        LOG.info("Subscribing")
                        async with contextlib.aclosing(client.events()) as events:
                            async for event in events:
                                login.accepted()
                                LOG.info("%-14s %-11s active=%s source=%s data=%s", event.rule, event.operation,
                                         event.active, event.source, event.data)
                                if event.active and event.operation != "Initialized":
                                    counts[event.rule] = counts.get(event.rule, 0) + 1
                    except (OnvifError, aiohttp.ClientError) as exc:
                        wait = login.wait(isinstance(exc, OnvifLoginError), 5)
                        LOG.warning("Subscription ended: %s; retrying in %.0f s", exc, wait)
                        await asyncio.sleep(wait)
    LOG.info("Switched on during this run: %s", counts or "nothing")
    return counts
