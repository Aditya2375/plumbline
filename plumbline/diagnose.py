"""Read a CI log and say what failed, where and under which environment."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

HEAD = re.compile(r"^(FAIL|ERROR): (\S+) \(([\w.]+)\)\s*$", re.M)
FRAME = re.compile(r'^\s*File "([^"]+)", line (\d+), in (\S+)', re.M)
EXC = re.compile(r"^([A-Za-z_][\w.]*(?:Error|Exception|Exit|Warning)): ?(.*)$", re.M)
ENV_LINE = re.compile(r"^\[ci\] env:\s*(.+)$", re.M)
JS_FAIL = re.compile(r"^\s*FAIL\s+(\S+)\s*>\s*(.+)$", re.M)
EXPECTED = re.compile(r"Expected:\s*(.+)\n\s*Received:\s*(.+)")


@dataclass
class Failure:
    test: str
    kind: str                      # FAIL or ERROR
    exc_type: str = ""
    message: str = ""
    frames: list[tuple[str, int, str]] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"test": self.test, "kind": self.kind, "exc_type": self.exc_type,
                "message": self.message[:200], "frames": [list(f) for f in self.frames[-4:]]}


@dataclass
class Diagnosis:
    env: dict[str, str]
    failures: list[Failure]
    ecosystem: str                 # "python" or "other"
    hints: list[str]

    def as_dict(self) -> dict:
        return {"env": self.env, "failures": [f.as_dict() for f in self.failures],
                "ecosystem": self.ecosystem, "hints": self.hints}


def parse_env(text: str) -> dict[str, str]:
    env: dict[str, str] = {}
    for m in ENV_LINE.finditer(text):
        for pair in m.group(1).split():
            if "=" in pair:
                k, _, v = pair.partition("=")
                env[k] = v
    return env


def diagnose(log: str) -> Diagnosis:
    env = parse_env(log)
    failures: list[Failure] = []
    heads = list(HEAD.finditer(log))
    for i, m in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(log)
        block = log[m.end():end]
        f = Failure(test=f"{m.group(3)}.{m.group(2)}" if not m.group(3).endswith(m.group(2)) else m.group(3), kind=m.group(1))
        f.frames = [(p, int(n), fn) for p, n, fn in FRAME.findall(block)]
        excs = EXC.findall(block)
        if excs:
            f.exc_type, f.message = excs[-1][0], excs[-1][1].strip()
        failures.append(f)
    ecosystem = "python" if failures else "other"
    if not failures:
        for m in JS_FAIL.finditer(log):
            f = Failure(test=f"{m.group(1)} > {m.group(2).strip()}", kind="FAIL")
            exp = EXPECTED.search(log[m.end():m.end() + 400])
            if exp:
                f.message = f"expected {exp.group(1).strip()} but received {exp.group(2).strip()}"
            failures.append(f)
    hints = []
    tz = env.get("TZ", "")
    if tz and tz.upper() not in ("UTC", "GMT", "ETC/UTC") and failures:
        for f in failures:
            if re.search(r"\d{4}-\d{2}-\d{2}", f.message):
                hints.append(f"the failing check compares dates and CI ran with TZ={tz}; suspect a timezone-dependent result")
                break
    return Diagnosis(env=env, failures=failures, ecosystem=ecosystem, hints=hints)


def failures_from_rows(rows: list[dict]) -> list[Failure]:
    """Failures from the sandbox runner's own results (not from any log text)."""
    out = []
    for r in rows:
        if r.get("status") not in ("fail", "error"):
            continue
        trace = r.get("trace", "")
        f = Failure(test=r.get("test", "?"), kind="FAIL" if r["status"] == "fail" else "ERROR")
        f.frames = [(p, int(n), fn) for p, n, fn in FRAME.findall(trace)]
        excs = EXC.findall(trace)
        if excs:
            f.exc_type, f.message = excs[-1][0], excs[-1][1].strip()
        out.append(f)
    return out
