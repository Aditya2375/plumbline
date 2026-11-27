import json
import tempfile
from pathlib import Path

from plumbline import scenarios
from plumbline.agent import run_event
from plumbline.config import Settings
from plumbline.killswitch import KillSwitch

_DEMO = None


def demo_dir() -> Path:
    global _DEMO
    if _DEMO is None:
        _DEMO = Path(tempfile.mkdtemp(prefix="plumbline-demo-"))
        scenarios.build(_DEMO)
    return _DEMO


def run(name: str, test_timeout: int = 30):
    """Run one scenario in a fresh home with a fresh copy of its repository."""
    demo = demo_dir()
    scenarios.build(demo, only=[name])
    home = Path(tempfile.mkdtemp(prefix="plumbline-home-"))
    s = Settings(home=home, projects_file=demo / "projects.json", test_timeout=test_timeout).ensure()
    res = run_event(demo / "events" / name, s, KillSwitch(home))
    run_dir = home / "runs" / res["run"]
    out = {"res": res, "dir": run_dir, "repo": demo / "repos" / name}
    for f in ("outbox.md", "escalations.md"):
        out[f] = (run_dir / f).read_text() if (run_dir / f).exists() else ""
    return out


def trace_kinds(run_dir: Path):
    return [json.loads(l) for l in (run_dir / "trace.jsonl").read_text().splitlines()]
