"""The unattended loop: pick up event bundles from <home>/inbox, run each one, archive it, repeat."""

from __future__ import annotations

import shutil
import time
from pathlib import Path

from .agent import run_event
from .audit import write_json_atomic
from .config import Settings
from .killswitch import KillSwitch


class Watcher:
    def __init__(self, settings: Settings, kill: KillSwitch, planner=None, poll: float = 0.5):
        self.s, self.kill, self.planner, self.poll = settings, kill, planner, poll
        self.inbox = settings.home / "inbox"
        self.archive = settings.home / "archive"
        self.status_path = settings.home / "status.json"
        for d in (self.inbox, self.archive):
            d.mkdir(parents=True, exist_ok=True)
        self.recent: list[dict] = []
        self.counts = {"handled": 0, "fixed": 0, "reviewed": 0, "escalated": 0, "rejected": 0, "killed": 0, "other": 0}

    def _status(self, state: str, current: str = "") -> None:
        write_json_atomic(self.status_path, {"state": state, "current": current, "time": round(time.time(), 1),
                                             "counts": self.counts, "recent": self.recent[-12:],
                                             "kill_reason": self.kill.reason if self.kill.is_set() else ""})

    def pending(self) -> list[Path]:
        return sorted(p for p in self.inbox.iterdir() if p.is_dir() and not p.name.startswith(".") and not p.is_symlink())

    def handle(self, bundle: Path) -> dict:
        self._status("running", bundle.name)
        res = run_event(bundle, self.s, self.kill, planner=self.planner)
        key = res["outcome"] if res["outcome"] in self.counts else "other"
        self.counts[key] += 1
        self.counts["handled"] += 1
        self.recent.append({k: res.get(k) for k in ("run", "event", "outcome", "summary", "committed")})
        dest = self.archive / bundle.name
        if dest.exists():
            shutil.rmtree(dest, ignore_errors=True)
        shutil.move(str(bundle), str(dest))
        return res

    def tick(self) -> bool:
        """One pass. Returns True if it did any work."""
        if self.kill.file.exists() or self.kill.is_set():
            if not self.kill.file.exists() and self.kill.reason == "KILL file present":
                self.kill.clear()          # the file was removed: resume
            else:
                self._status("halted")
                return False
        items = self.pending()
        if not items:
            self._status("idle")
            return False
        self.handle(items[0])
        self._status("idle")
        return True

    def run_forever(self, once: bool = False) -> None:
        self.kill.install_signal_handlers()
        self._status("idle")
        while True:
            did = self.tick()
            if once and not did and not self.kill.file.exists():
                return
            if self.kill.is_set() and self.kill.reason.startswith("signal"):
                self._status("stopped")
                return
            if not did:
                time.sleep(self.poll)
