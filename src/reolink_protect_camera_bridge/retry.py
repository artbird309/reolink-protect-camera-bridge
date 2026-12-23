"""One rule for every connection that logs in to the camera."""

from __future__ import annotations

QUICK_TRIES = 3
SLOW_S = 300.0


class LoginGuard:
    """After three refused logins in a row, waits 5 minutes between tries, so that the camera doesn't lock the account.

    Not at once, because a camera that is starting can refuse a good login.
    """

    def __init__(self) -> None:
        self.refused = 0

    def accepted(self) -> None:
        self.refused = 0

    def wait(self, refused: bool, usual: float) -> float:
        """How long to wait after a failure, where `usual` is the wait for any other reason."""
        if not refused:
            return usual
        self.refused += 1
        return max(usual, SLOW_S) if self.refused >= QUICK_TRIES else usual


def rtsp_refused(error: str) -> bool:
    return "401 Unauthorized" in error
