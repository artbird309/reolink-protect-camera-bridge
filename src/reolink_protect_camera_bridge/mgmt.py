"""The camera's HTTPS API on 443, through which Protect adopts it. Adapted from g6emu's mgmt.py (Apache-2.0); modified.

Every request must come from the configured controller; anything else gets 403.
"""

from __future__ import annotations

import logging
import secrets
import time
from typing import TYPE_CHECKING, Any

from aiohttp import web

from .redact import register_secret

if TYPE_CHECKING:
    from .device import Device

LOG = logging.getLogger(__name__)
COOKIE = "AIROS_SESSIONID"
SESSION_TTL_S = 3600


class MgmtApi:
    def __init__(self, device: Device) -> None:
        self.device = device
        self.sessions: dict[str, float] = {}

    def app(self) -> web.Application:
        app = web.Application(middlewares=[self._guard], client_max_size=64 * 1024)
        for version in ("1.1", "1.2"):
            app.router.add_get(f"/api/{version}/version", self.version)
            app.router.add_post(f"/api/{version}/login", self.login)
            app.router.add_get(f"/api/{version}/status", self.status)
            app.router.add_post(f"/api/{version}/manage", self.manage)
        return app

    @web.middleware
    async def _guard(self, request: web.Request, handler: Any) -> web.StreamResponse:
        if request.remote != self.device.config.controller:
            LOG.warning("Refused %s %s from %s", request.method, request.path, request.remote)
            return web.Response(status=403)
        try:
            response = await handler(request)
        except web.HTTPException as exc:
            LOG.info("%s %s from the console -> %d", request.method, request.path, exc.status)
            raise
        LOG.info("%s %s from the console -> %d", request.method, request.path, response.status)
        return response

    @staticmethod
    async def _json(request: web.Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            raise web.HTTPBadRequest(text="JSON object required")
        return body

    def _authenticated(self, request: web.Request) -> bool:
        now = time.monotonic()
        self.sessions = {sid: expiry for sid, expiry in self.sessions.items() if expiry > now}
        return request.cookies.get(COOKIE) in self.sessions

    async def version(self, request: web.Request) -> web.Response:
        return web.json_response({"version": "1.2"})

    async def login(self, request: web.Request) -> web.Response:
        body = await self._json(request)
        if not self.device.identity.check_password(body.get("username"), body.get("password")):
            return web.json_response({"error": "Invalid credentials"}, status=401)
        sid = secrets.token_hex(16)
        self.sessions[sid] = time.monotonic() + SESSION_TTL_S
        response = web.json_response(self.device.status())
        response.set_cookie(COOKIE, sid, httponly=True, secure=True, path="/")
        return response

    async def status(self, request: web.Request) -> web.Response:
        if not self._authenticated(request):
            return web.Response(status=401)
        return web.json_response(self.device.status())

    async def manage(self, request: web.Request) -> web.Response:
        body, identity = await self._json(request), self.device.identity
        if not (self._authenticated(request) or identity.check_password(body.get("username"), body.get("password"))):
            LOG.warning("Refused adoption: the credentials did not match")
            return web.Response(status=401)
        if identity.adopted:
            return web.json_response({"error": "Already adopted"}, status=409)
        mgmt = body["mgmt"] if isinstance(body.get("mgmt"), dict) else body
        token = mgmt.get("token")
        if not isinstance(token, str) or not token:
            return web.json_response({"error": "Missing token"}, status=400)
        register_secret(token)
        identity.token = token
        username, password = mgmt.get("username"), mgmt.get("password")
        if isinstance(username, str) and isinstance(password, str) and username and password:
            identity.set_password(username, password)
        identity.save()
        # mgmt.hosts is ignored on purpose: the link only ever goes to the configured controller.
        LOG.info("Adoption request accepted")
        self.device.wake.set()
        return web.json_response({"status": "ok"})
