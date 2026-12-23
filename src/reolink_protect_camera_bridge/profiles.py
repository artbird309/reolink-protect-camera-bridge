"""Model identity, read from a data file so another UniFi model is a one-line config change.

Adapted from g6emu's profiles.py (Apache-2.0); modified.
"""

from __future__ import annotations

from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from .tlv import T


@dataclass
class Profile:
    name: str
    model: str
    sysid: int
    platform: str
    firmware: str  # short, "5.5.45": what the hello message and the camera-firmware header carry
    firmware_build: str
    hwrev: int
    discovery_extra: list[tuple[int, bytes]]
    hello_extra: dict[str, Any]
    features: dict[str, Any]

    @property
    def full_firmware(self) -> str:
        """The long form that real cameras put in discovery, e.g. UVC.SAV530q.v5.6.25.67.e213b15.261116.1049."""
        chip = self.platform.replace("sav", "SAV", 1).replace("s2l", "S2L", 1)
        return f"UVC.{chip}.v{self.firmware}.67.{self.firmware_build}"

    def discovery_fields(self, *, mac: bytes, ip: bytes, uptime: int, hostname: str, adopted: bool,
                         guid: str) -> list[tuple[int, bytes]]:
        address = mac + ip
        return [
            (T.IPINFO, address),
            (T.PRIMARY_ADDRESS, address),
            (T.HWADDR, mac),
            (T.UPTIME, max(0, min(uptime, 0xFFFFFFFF)).to_bytes(4, "big")),
            (T.HOSTNAME, hostname.encode()[:63]),
            (T.PLATFORM, self.model.encode()[:63]),
            (T.DEFAULT, bytes([not adopted])),
            (T.FW_VERSION, self.full_firmware.encode()[:127]),
            (T.SYSID, self.sysid.to_bytes(2, "little")),
            (T.GUID, guid.encode()),
            *self.discovery_extra,
        ]


def load(name: str) -> Profile:
    """A built-in profile by name, or a file by path (anything with a slash)."""
    if "/" in name:
        text = Path(name).read_text()
    else:
        source = resources.files(__package__) / "data" / "profiles" / f"{name}.yaml"
        if not source.is_file():
            raise ValueError(f"no built-in profile named {name!r}")
        text = source.read_text()
    try:
        return _parse(yaml.safe_load(text))
    except (KeyError, TypeError, AttributeError, yaml.YAMLError) as exc:
        raise ValueError(f"profile {name} is incomplete or damaged ({type(exc).__name__}: {exc})") from None


def _parse(raw: dict[str, Any]) -> Profile:
    return Profile(
        name=raw["name"], model=raw["model"], sysid=int(raw["sysid"]), platform=raw["platform"],
        firmware=str(raw["firmware"]), firmware_build=raw["firmware_build"], hwrev=int(raw.get("hwrev", 0)),
        discovery_extra=[(int(k), bytes.fromhex(v)) for k, v in (raw.get("discovery_extra") or {}).items()],
        hello_extra=raw.get("hello_extra") or {}, features=raw["features"],
    )
