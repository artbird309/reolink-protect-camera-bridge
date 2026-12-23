"""Device certificate and console pinning.

ensure_certificate is adapted from Keystone's tls.py via g6emu (Apache-2.0); modified.
"""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import ipaddress
import logging
import re
import ssl
from pathlib import Path

import aiohttp
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from .identity import write_whole

LOG = logging.getLogger(__name__)


def ensure_certificate(state_dir: Path, mac: str, ip: str) -> tuple[Path, Path]:
    """Self-signed certificate with CN=MAC, for the HTTPS server and as the client certificate towards the console."""
    cert_path, key_path = state_dir / "device.crt", state_dir / "device.key"
    if cert_path.is_file() and key_path.is_file():
        return cert_path, key_path
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, mac.upper())])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    write_whole(key_path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                            serialization.NoEncryption()))
    write_whole(cert_path, cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


def server_context(cert: Path, key: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx


class Console:
    """HTTPS and WebSocket access to the controller, authenticated by certificate fingerprint.

    A fingerprint comes from the config, or is stored the first time a port is used. aiohttp then checks it after
    the TLS handshake and before it sends any request. Requests must pass `ssl=console.client_tls`, which presents
    the device certificate; the fingerprint on the connector still applies.
    """

    def __init__(self, state_dir: Path, host: str, source_ip: str, cert: Path, key: Path,
                 fingerprints: dict[int, bytes], ports: tuple[int, ...]) -> None:
        self.state_dir, self.host, self.source_ip = state_dir, host, source_ip
        self.preset, self.ports = fingerprints, ports  # all we need, the control port first
        self.pinning = asyncio.Lock()
        self.client_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.client_tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.client_tls.check_hostname = False
        self.client_tls.verify_mode = ssl.CERT_NONE  # the console is self-signed: the fingerprint decides instead
        self.client_tls.load_cert_chain(cert, key)

    async def fingerprint(self, port: int) -> bytes:
        if (known := self.preset.get(port) or self._pinned(port)) is not None:
            return known
        async with self.pinning:
            return self._pinned(port) or await self._pin(port)

    async def pin_others(self) -> None:
        """Pins the ports we haven't used yet, so nobody who shows up later can be the first one there. Call it only on
        a connection that was checked: otherwise an impostor's certificates could be stored."""
        for port in self.ports:
            try:
                await self.fingerprint(port)
            except (OSError, ValueError) as exc:
                LOG.info("The console's certificate on port %d is not pinned yet: %s", port, str(exc) or "no answer")

    def _pinned(self, port: int) -> bytes | None:
        pin = self.state_dir / f"console-{port}.sha256"
        if not pin.is_file():
            return None
        text = pin.read_text().strip()
        if not re.fullmatch(r"[0-9a-f]{64}", text):
            raise ValueError(f"{pin} is damaged; delete it if you trust the network, to pin the certificate again")
        return bytes.fromhex(text)

    async def _pin(self, port: int) -> bytes:
        _, writer = await asyncio.wait_for(asyncio.open_connection(
            self.host, port, ssl=self.client_tls, local_addr=(self.source_ip, 0)), 5)
        der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        writer.close()
        digest = hashlib.sha256(der).digest()
        write_whole(self.state_dir / f"console-{port}.sha256", f"{digest.hex()}\n".encode())
        LOG.info("Pinned the console's certificate on port %d: sha256 %s", port, digest.hex())
        return digest

    async def session(self, port: int) -> aiohttp.ClientSession:
        connector = aiohttp.TCPConnector(ssl=aiohttp.Fingerprint(await self.fingerprint(port)),
                                         local_addr=(self.source_ip, 0))
        return aiohttp.ClientSession(connector=connector)

    def forget(self) -> None:
        for pin in self.state_dir.glob("console-*.sha256"):
            pin.unlink()
