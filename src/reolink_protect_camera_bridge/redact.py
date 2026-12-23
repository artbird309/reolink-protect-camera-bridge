"""Keeps credentials and adoption tokens out of every log line, including tracebacks."""

from __future__ import annotations

import logging
import re
from urllib.parse import quote

_USERINFO = re.compile(r"(\w+://)[^\s'\"]*@")  # greedy up to the last @, so a raw / or @ in a password is covered
_TOKEN = re.compile(r"(token=)[^&\s'\")]+")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_secrets: set[str] = set()


def register_secret(value: str) -> None:
    """Mask this literal value, and its URL-encoded form, wherever it appears."""
    if value:
        _secrets.update({value, quote(value, safe="")})


def redact(text: str) -> str:
    for secret in sorted(_secrets, key=len, reverse=True):
        text = text.replace(secret, "***")
    return _TOKEN.sub(r"\1***", _USERINFO.sub(r"\1***@", text))


def error_tail(raw: bytes, limit: int = 300) -> str:
    """The end of a program's error output. Redacted before it is cut, so a cut can't split a secret."""
    return redact(raw.decode(errors="replace").strip())[-limit:]


class RedactingFormatter(logging.Formatter):
    def formatMessage(self, record: logging.LogRecord) -> str:
        """One line per message: text from the network must not look like a line of ours."""
        return _CONTROL.sub(lambda found: repr(found[0])[1:-1], super().formatMessage(record))

    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


def setup_logging(level: str) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(RedactingFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logging.basicConfig(level=level.upper(), handlers=[handler], force=True)
