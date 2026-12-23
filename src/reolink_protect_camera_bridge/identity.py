"""Persistent state: MAC, GUID, adoption and management credentials.

Adapted from g6emu's identity.py (Apache-2.0); modified.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .profiles import Profile

MAC_PREFIX = "28704E"  # a Ubiquiti prefix: Protect 7.4.118+ refuses devices with any other
FACTORY_CREDENTIALS = {("ubnt", "ubnt"), ("ui", "ui")}  # accepted only before adoption, like a real camera


def write_whole(path: Path, data: bytes) -> None:
    """Replaces a file so that a crash or power cut leaves the old one or the new one, never half of it."""
    draft = path.with_name(path.name + ".tmp")
    with os.fdopen(os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    draft.replace(path)


@dataclass
class Identity:
    mac: str  # 12 uppercase hex characters
    guid: str
    adopted: bool = False
    token: str | None = field(default=None, repr=False)
    credential: dict | None = field(default=None, repr=False)  # {"username", "salt", "hash"} (PBKDF2)
    firmware: str | None = None  # what Protect last "installed"
    firmware_model: str | None = None  # the profile it was for; None: not known, so it counts for any
    path: Path | None = field(default=None, repr=False, compare=False)

    def save(self) -> None:
        assert self.path is not None
        data = {k: v for k, v in asdict(self).items() if k != "path"}
        write_whole(self.path, json.dumps(data, indent=2).encode())

    def firmware_for(self, profile: Profile, setting: str | None) -> str:
        """The setting (or the profile's version), unless Protect has since installed a newer one on this model."""
        wanted = setting or profile.firmware
        if not self.firmware or self.firmware_model not in (None, profile.name):
            return wanted
        return max(wanted, self.firmware, key=lambda version: [int(part) for part in version.split(".")])

    def check_password(self, username: object, password: object) -> bool:
        if not isinstance(username, str) or not isinstance(password, str):
            return False
        if not self.adopted and (username, password) in FACTORY_CREDENTIALS:
            return True  # also if an earlier attempt got as far as setting a password
        if self.credential is None:
            return False
        derived = _derive(password, bytes.fromhex(self.credential["salt"]))
        return (hmac.compare_digest(username.encode(), self.credential["username"].encode())
                and hmac.compare_digest(derived, self.credential["hash"]))

    def set_password(self, username: str, password: str) -> None:
        salt = secrets.token_bytes(16)
        self.credential = {"username": username, "salt": salt.hex(), "hash": _derive(password, salt)}

    def reset(self) -> None:
        """Forget the controller but keep the MAC: what a factory reset does."""
        self.adopted, self.token, self.credential = False, None, None


def _derive(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000).hex()


def load_or_create(state_dir: Path) -> Identity:
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if state_dir.stat().st_mode & 0o077:
        state_dir.chmod(0o700)
    path = state_dir / "identity.json"
    if path.is_file():
        try:
            return Identity(**json.loads(path.read_text()), path=path)
        except (ValueError, TypeError):
            raise ValueError(f"{path} is damaged; delete it and adopt the camera again") from None
    identity = Identity(mac=MAC_PREFIX + secrets.token_bytes(3).hex().upper(),
                        guid=str(uuid.uuid4()), path=path)
    identity.save()
    return identity
