"""The adoption token from the console's manage-payload page, read from its own file."""

from __future__ import annotations

import json
from pathlib import Path

from .redact import register_secret


def read_token(path: Path) -> str | None:
    """The token, or None if there is none. The file may hold the bare token or the whole manage-payload JSON."""
    try:
        text = path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return None
    if text.startswith("{"):
        try:
            text = json.loads(text)["mgmt"]["token"]
        except (ValueError, KeyError, TypeError):
            raise ValueError("the adoption token file is JSON without mgmt.token") from None
    if not text:
        return None
    if not isinstance(text, str) or len(text) > 4096 or not text.isascii() or not text.isprintable() or " " in text:
        raise ValueError("the adoption token file does not hold a single token")
    register_secret(text)
    return text
