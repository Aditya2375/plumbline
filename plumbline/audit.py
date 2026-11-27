"""Audit trail: one JSON line per event, each line hashed with the one before it.

The chain does not stop someone with write access from rewriting the whole file. It does make a
partial edit, a deleted line or a reordered line show up when `verify` runs.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path

GENESIS = "0" * 64


def _digest(prev: str, body: dict) -> str:
    blob = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256((prev + blob).encode("utf-8")).hexdigest()


class Trace:
    def __init__(self, path: Path, run_id: str):
        self.path = Path(path)
        self.run_id = run_id
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._seq = 0
        self._prev = GENESIS
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                self._seq, self._prev = rec["seq"], rec["hash"]

    def emit(self, kind: str, **data) -> dict:
        with self._lock:
            self._seq += 1
            body = {"seq": self._seq, "ts": round(time.time(), 3), "run": self.run_id, "kind": kind, "data": data}
            body_hash = _digest(self._prev, body)
            rec = dict(body, prev=self._prev, hash=body_hash)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())
            self._prev = body_hash
            return rec


def verify(path: Path) -> tuple[bool, str]:
    """Return (ok, message) for a trace file."""
    prev, n = GENESIS, 0
    for i, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        try:
            rec = json.loads(line)
        except ValueError:
            return False, f"line {i}: not valid JSON"
        body = {k: rec[k] for k in ("seq", "ts", "run", "kind", "data") if k in rec}
        if rec.get("prev") != prev:
            return False, f"line {i}: chain broken (previous hash does not match)"
        if _digest(prev, body) != rec.get("hash"):
            return False, f"line {i}: content does not match its hash"
        if rec.get("seq") != n + 1:
            return False, f"line {i}: sequence jumps from {n} to {rec.get('seq')}"
        prev, n = rec["hash"], rec["seq"]
    return True, f"{n} events, chain intact"


def write_json_atomic(path: Path, obj) -> None:
    tmp = Path(str(path) + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)
