"""Kill switch. Any of these stops the run: a KILL file in the state directory, SIGINT or SIGTERM,
the monitor's kill button, or `plumbline kill`. Checked before every tool call and every 50 ms while
a sandboxed command is running, in which case the command's whole process group is killed."""

from __future__ import annotations

import signal
import threading
from pathlib import Path


class Killed(Exception):
    """Raised inside the agent when the kill switch is thrown."""


class KillSwitch:
    def __init__(self, home: Path):
        self.file = Path(home) / "KILL"
        self._event = threading.Event()
        self.reason = ""

    def trigger(self, reason: str = "kill requested") -> None:
        self.reason = reason
        self._event.set()

    def is_set(self) -> bool:
        if self._event.is_set():
            return True
        if self.file.exists():
            self.reason = self.reason or "KILL file present"
            self._event.set()
            return True
        return False

    def check(self) -> None:
        if self.is_set():
            raise Killed(self.reason or "kill requested")

    def clear(self) -> None:
        self._event.clear()
        self.reason = ""
        try:
            self.file.unlink()
        except FileNotFoundError:
            pass

    def install_signal_handlers(self) -> None:
        if threading.current_thread() is not threading.main_thread():
            return

        def handler(signum, _frame):
            self.trigger(f"signal {signal.Signals(signum).name}")

        signal.signal(signal.SIGINT, handler)
        signal.signal(signal.SIGTERM, handler)
