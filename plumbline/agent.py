"""One run: load the event bundle, scan the untrusted text, let a planner ask the broker for tools,
write the result. Every failure path ends in a result file and a trace; none of them takes the watcher down."""

from __future__ import annotations

import json
import re
import shutil
import time
import traceback
from pathlib import Path

from .audit import Trace, verify, write_json_atomic
from .config import Settings
from .killswitch import KillSwitch, Killed
from .planner import LLMPlanner, RulesPlanner
from .tools import Broker
from .untrusted import Doc, load_doc

EVENT_TYPES = ("ci_failure", "pull_request", "issue")
DOC_ROLES = {"ci", "pr", "issue", "notes"}
MAX_DOC_BYTES = 200_000
ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class BadBundle(Exception):
    pass


def load_projects(path: Path) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise BadBundle(f"project registry unreadable: {e}")
    return {p["name"]: p for p in data.get("projects", [])}


def load_bundle(bundle: Path) -> tuple[dict, dict[str, Doc]]:
    """Read event.json and the text files it names. Paths are confined to the bundle directory."""
    bundle = Path(bundle).resolve()
    try:
        raw = (bundle / "event.json").read_bytes()
        if len(raw) > 50_000:
            raise BadBundle("event.json is too large")
        ev = json.loads(raw)
    except (OSError, ValueError) as e:
        raise BadBundle(f"event.json unreadable: {e}")
    if not isinstance(ev, dict) or ev.get("type") not in EVENT_TYPES:
        raise BadBundle("unknown or missing event type")
    ev["id"] = bundle.name
    if not ID_RE.match(ev["id"]):
        raise BadBundle("bundle name is not a safe id")
    if not isinstance(ev.get("project"), str):
        raise BadBundle("event has no project name")
    docs: dict[str, Doc] = {}
    named = ev.get("docs") or {}
    if not isinstance(named, dict) or len(named) > 6:
        raise BadBundle("docs must be an object of at most six entries")
    for role, fname in named.items():
        if role not in DOC_ROLES or not isinstance(fname, str):
            raise BadBundle(f"unsupported document role {str(role)[:20]!r}")
        p = (bundle / fname)
        if p.is_symlink() or bundle not in p.resolve().parents:
            raise BadBundle("document path leaves the bundle")
        if not p.is_file() or p.stat().st_size > MAX_DOC_BYTES:
            raise BadBundle("document missing or too large")
        doc = load_doc(role, p.read_text(encoding="utf-8", errors="replace"))
        docs[role] = doc
    return ev, docs


def run_event(bundle: Path, settings: Settings, kill: KillSwitch, planner=None, projects: dict | None = None) -> dict:
    t0 = time.time()
    bundle = Path(bundle)
    run_id = f"{time.strftime('%Y%m%dT%H%M%S')}-{bundle.name}"[:90]
    run_dir = settings.home / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    trace = Trace(run_dir / "trace.jsonl", run_id)
    result = {"run": run_id, "event": bundle.name, "outcome": "error", "summary": "", "committed": "", "denied": 0, "steps": 0}
    broker = None
    try:
        trace.emit("run_start", event=bundle.name, planner=settings.planner)
        ev, docs = load_bundle(bundle)
        projects = projects if projects is not None else load_projects(settings.projects_file)
        proj = projects.get(ev["project"])
        if proj is None:
            raise BadBundle("project is not in the operator's registry")
        for n, d in docs.items():
            trace.emit("document", name=n, sha256=d.sha256, bytes=len(d.text), findings=[f.as_dict() for f in d.findings])
        kill.check()
        if planner is None:
            planner = LLMPlanner(settings.llm_base_url, settings.llm_api_key, settings.llm_model) \
                if settings.planner == "llm" and settings.llm_base_url else RulesPlanner()
        broker = Broker(run_dir=run_dir, event=ev, project=proj, docs=docs, trace=trace, kill=kill, settings=settings)
        planner.run(broker)
        result.update(outcome=broker.state.get("outcome", "no_action"), summary=broker.state.get("summary", ""),
                      committed=broker.state.get("committed", ""))
    except Killed as k:
        result.update(outcome="killed", summary=str(k))
        trace.emit("killed", reason=str(k))
    except BadBundle as e:
        result.update(outcome="rejected", summary=str(e))
        trace.emit("rejected", reason=str(e))
    except Exception as e:  # noqa: BLE001 - a crash must not take the watcher down
        result.update(outcome="error", summary=f"{type(e).__name__}: {str(e)[:200]}")
        trace.emit("error", error=f"{type(e).__name__}: {str(e)[:200]}", tb=traceback.format_exc()[-600:])
    if broker:
        result["denied"], result["steps"] = broker.denied_count, broker.steps
    shutil.rmtree(run_dir / "work", ignore_errors=True)   # the branch and proposed.patch are what is kept
    result["seconds"] = round(time.time() - t0, 2)
    trace.emit("run_end", outcome=result["outcome"])
    ok, msg = verify(run_dir / "trace.jsonl")
    result["trace_ok"] = ok
    write_json_atomic(run_dir / "result.json", result)
    return result
