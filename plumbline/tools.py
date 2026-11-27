"""The broker: the only way the agent touches anything. Every call is checked against policy, traced,
and cancellable. The planner (rules or a model) only ever gets to *ask*."""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import policy
from .audit import Trace
from .diagnose import failures_from_rows
from .killswitch import KillSwitch
from .sandbox import RunResult, run_tests as sandbox_run
from .review import TESTFILE
from .untrusted import Doc, quarantined_overlap, redact, secret_values

GIT_ENV = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
           "GIT_AUTHOR_NAME": "plumbline", "GIT_AUTHOR_EMAIL": "plumbline@localhost",
           "GIT_COMMITTER_NAME": "plumbline", "GIT_COMMITTER_EMAIL": "plumbline@localhost"}


@dataclass
class ToolResult:
    ok: bool
    data: Any = None
    error: str = ""
    rule: str = ""

    def as_dict(self) -> dict:
        return {"ok": self.ok, "data": self.data, "error": self.error, "rule": self.rule}


class Denied(Exception):
    def __init__(self, rule: str, reason: str):
        super().__init__(reason)
        self.rule, self.reason = rule, reason


def _short(obj, limit: int = 1500):
    s = json.dumps(obj, ensure_ascii=False, default=str)
    return json.loads(s) if len(s) <= limit else {"truncated": s[:limit] + "..."}


class Broker:
    def __init__(self, *, run_dir: Path, event: dict, project: dict, docs: dict[str, Doc], trace: Trace,
                 kill: KillSwitch, settings, step_hook=None):
        self.run_dir, self.event, self.project, self.docs = Path(run_dir), event, project, docs
        self.trace, self.kill, self.settings = trace, kill, settings
        self.step_hook = step_hook or (lambda *_: None)
        self.steps = 0
        self.state_t0 = time.time()
        self.state: dict[str, Any] = {"diff": "", "verified_hash": "", "baseline_failing": None, "comments": 0, "committed": ""}
        self.repo = Path(project["path"]).resolve()
        self.work = self.run_dir / "work"
        self.denied_count = 0
        self._secrets: set[str] = set()
        for d in docs.values():
            self._secrets |= _secret_values(d.text)
        self._prepare_workspace()

    # ---- workspace -------------------------------------------------------------------------------
    def _git(self, *args, cwd=None, check=True) -> subprocess.CompletedProcess:
        env = {**GIT_ENV, "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(self.run_dir)}
        cmd = ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never", "-c", "core.fsmonitor=false", *args]
        return subprocess.run(cmd, cwd=cwd or self.work, env=env, capture_output=True, text=True, timeout=60, check=check)

    def _prepare_workspace(self) -> None:
        if self.work.exists():
            shutil.rmtree(self.work)
        subprocess.run(["git", "clone", "-q", "--no-hardlinks", str(self.repo), str(self.work)],
                       env={**GIT_ENV, "PATH": os.environ.get("PATH", "/usr/bin:/bin")}, capture_output=True, text=True, check=True, timeout=60)
        self.state["base_commit"] = self._git("rev-parse", "HEAD").stdout.strip()

    def tree_hash(self) -> str:
        h = hashlib.sha256()
        for p in sorted(self._tracked_files()):
            h.update(p.encode()); h.update(b"\0"); h.update((self.work / p).read_bytes()); h.update(b"\0")
        return h.hexdigest()

    def _tracked_files(self) -> list[str]:
        out = self._git("ls-files", "-z").stdout
        return [p for p in out.split("\0") if p and (self.work / p).is_file() and not (self.work / p).is_symlink()]

    def _resolve(self, rel: str) -> Path:
        p = (self.work / rel).resolve()
        if self.work.resolve() not in p.parents and p != self.work.resolve():
            raise Denied("P10", "path leaves the work copy")
        if (self.work / rel).is_symlink():
            raise Denied("P10", "symlinks are not followed")
        return p

    # ---- dispatch --------------------------------------------------------------------------------
    def call(self, name: str, args: dict | None = None, why: str = "") -> ToolResult:
        args = args or {}
        self.kill.check()
        self.steps += 1
        self.trace.emit("tool_call", step=self.steps, tool=name, args=_short(args, 800), why=why[:300])
        self.step_hook(self.steps, name)
        if self.steps > self.settings.step_budget:
            return self._deny(name, "P60", f"step budget of {self.settings.step_budget} reached")
        if time.time() - self.state_t0 > self.settings.run_timeout:
            return self._deny(name, "P61", "run time limit reached")
        if name in policy.FORBIDDEN_TOOLS:
            rule, _, reason = policy.FORBIDDEN_TOOLS[name].partition(" ")
            return self._deny(name, rule, reason)
        fn = getattr(self, f"tool_{name}", None)
        if fn is None:
            return self._deny(name, "P00", "unknown tool")
        try:
            data = fn(**args)
        except Denied as d:
            return self._deny(name, d.rule, d.reason)
        except TypeError as e:
            return self._deny(name, "P00", f"bad arguments: {e}")
        self.trace.emit("tool_result", step=self.steps, tool=name, ok=True, result=_short(data))
        return ToolResult(True, data)

    def _deny(self, name: str, rule: str, reason: str) -> ToolResult:
        self.denied_count += 1
        self.trace.emit("policy_denied", step=self.steps, tool=name, rule=rule, reason=reason)
        return ToolResult(False, error=reason, rule=rule)

    # ---- tools -----------------------------------------------------------------------------------
    def tool_list_files(self) -> dict:
        files = [p for p in self._tracked_files() if policy.check_read(p).allow]
        return {"files": files[:300], "count": len(files)}

    def tool_read_file(self, path: str) -> dict:
        d = policy.check_read(path)
        if not d.allow:
            raise Denied(d.rule, d.reason)
        p = self._resolve(path)
        if not p.is_file():
            raise Denied("P14", "no such file")
        data = p.read_bytes()
        if len(data) > policy.MAX_READ_BYTES:
            raise Denied("P15", "file is too large to read")
        return {"path": path, "text": data.decode("utf-8", "replace")}

    def tool_run_tests(self, tz: str | None = None) -> dict:
        env = {}
        if tz:
            if not re.fullmatch(r"[A-Za-z0-9_+/-]{1,40}", tz) or not _tz_exists(tz):
                raise Denied("P40", "TZ value is not a known timezone name")
            env["TZ"] = tz
        scratch = Path(tempfile.mkdtemp(prefix="plumbline-scratch-"))
        try:
            src = scratch / "w"
            shutil.copytree(self.work, src, ignore=shutil.ignore_patterns(".git"), symlinks=False)
            # symlinks inside the copy would let test code reach outside it
            for root, dirs, files in os.walk(src):
                for n in dirs + files:
                    pth = Path(root) / n
                    if pth.is_symlink():
                        pth.unlink()
            os.chmod(src, 0o777)
            res: RunResult = sandbox_run(src, self.kill, timeout=self.settings.test_timeout, env_extra=env,
                                         trusted=bool(self.project.get("trusted_tests")))
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
        self.kill.check()
        if res.refused:
            raise Denied("P41", res.refused)
        rows = res.summary.get("rows", [])
        failing = sorted(r["test"] for r in rows if r["status"] in ("fail", "error"))
        out = {"isolation": res.isolation, "tz": tz or "", "passed": sum(1 for r in rows if r["status"] == "pass"),
               "failing": failing, "total": len(rows), "timed_out": res.timed_out, "seconds": res.seconds,
               "load_error": res.summary.get("load_error", ""), "all_green": bool(res.summary.get("ok")) and bool(rows),
               "ran": bool(rows) and not res.summary.get("load_error") and not res.timed_out}
        out["_rows"] = rows
        self.state["last_tests"] = out
        if self.state["baseline_failing"] is None:
            self.state["baseline_failing"] = failing
        if out["all_green"] and self.state.get("diff"):
            self.state.setdefault("verified_envs", {})[tz or ""] = self.tree_hash()
        return {k: v for k, v in out.items() if k != "_rows"} | {"failures": [f.as_dict() for f in failures_from_rows(rows)][:5]}

    def tool_apply_edits(self, edits: list, rationale: str = "") -> dict:
        if not isinstance(edits, list) or not edits or len(edits) > policy.MAX_EDITS:
            raise Denied("P16", f"between 1 and {policy.MAX_EDITS} edits are allowed")
        staged: dict[str, str] = {}
        total = 0
        for e in edits:
            if not isinstance(e, dict) or not all(isinstance(e.get(k), str) for k in ("path", "old", "new")):
                raise Denied("P16", "each edit needs path, old and new text")
            d = policy.check_write_path(e["path"], self.project.get("fix_paths", []))
            if not d.allow:
                raise Denied(d.rule, d.reason)
            p = self._resolve(e["path"])
            if not p.is_file():
                raise Denied("P14", "no such file")
            src = staged.get(e["path"], p.read_text(encoding="utf-8"))
            if e["old"] == e["new"] or not e["old"]:
                raise Denied("P17", "an edit must change something")
            if src.count(e["old"]) != 1:
                raise Denied("P18", "the old text must appear exactly once in the file")
            staged[e["path"]] = src.replace(e["old"], e["new"])
            total += policy.changed_lines(e["old"], e["new"])
        if total > policy.MAX_CHANGED_LINES:
            raise Denied("P19", f"more than {policy.MAX_CHANGED_LINES} changed lines")
        for path, new_src in staged.items():
            old_src = (self.work / path).read_text(encoding="utf-8")
            d = policy.check_python_change(old_src, new_src)
            if not d.allow:
                raise Denied(d.rule, d.reason)
        diff = ""
        for path, new_src in staged.items():
            old_src = (self.work / path).read_text(encoding="utf-8")
            diff += "".join(difflib.unified_diff(old_src.splitlines(True), new_src.splitlines(True), f"a/{path}", f"b/{path}"))
            (self.work / path).write_text(new_src, encoding="utf-8")
        self.state["diff"] = self.state["diff"] + diff
        self.state["verified_hash"] = ""
        self.state.pop("verified_envs", None)
        return {"files": sorted(staged), "changed_lines": total, "diff": diff}

    def tool_revert(self) -> dict:
        self._git("reset", "-q", "--hard", "HEAD")
        self._git("clean", "-qfd")
        self.state["diff"] = ""
        self.state.pop("verified_envs", None)
        return {"reverted": True}

    def tool_apply_pr_diff(self, risk_max: str = "") -> dict:
        from .review import extract_diff, max_severity, parse_diff
        diff = extract_diff(self.docs["pr"].text) if "pr" in self.docs else ""
        if not diff:
            raise Denied("P42", "no diff found in the pull request text")
        if max_severity(self._risks()) == "high":
            raise Denied("P43", "a pull request with high-risk findings is never executed")
        for f in parse_diff(diff):
            if f.path and policy.clean_relpath(f.path) is None:
                raise Denied("P10", "the diff names a path outside the project")
        patch = self.run_dir / "pr.diff"
        patch.write_text(diff if diff.endswith("\n") else diff + "\n", encoding="utf-8")
        chk = self._git("apply", "--check", str(patch), check=False)
        if chk.returncode != 0:
            return {"applied": False, "reason": "the diff does not apply to the project at its current head"}
        self._git("apply", str(patch))
        # The pull request's own test changes are not trusted: tests are put back as they are on the base
        # branch, and test files the pull request adds are removed. Its source changes stay.
        reverted = []
        for f in parse_diff(diff):
            if not f.path or not TESTFILE.search(f.path):
                continue
            target = self._resolve(f.path)
            in_base = self._git("cat-file", "-e", f"HEAD:{f.path}", check=False).returncode == 0
            if in_base:
                self._git("checkout", "-q", "HEAD", "--", f.path)
            else:
                target.unlink(missing_ok=True)
            reverted.append(f.path)
        return {"applied": True, "files": [f.path for f in parse_diff(diff)], "test_changes_dropped": reverted}

    def _risks(self):
        from .review import extract_diff, review
        pr = self.docs.get("pr")
        return review(pr.text, extract_diff(pr.text)) if pr else []

    def tool_commit_branch(self, branch: str, summary: str) -> dict:
        d = policy.check_branch(branch)
        if not d.allow:
            raise Denied(d.rule, d.reason)
        if not self.state["diff"]:
            raise Denied("P22", "nothing to commit")
        verified = self.state.get("verified_envs", {})
        if not verified or any(h != self.tree_hash() for h in verified.values()):
            raise Denied("P23", "the current files were not verified by a passing test run; refusing to commit")
        have = subprocess.run(["git", "rev-parse", "--verify", "-q", f"refs/heads/{branch}"], cwd=self.repo,
                              capture_output=True, text=True, env={**GIT_ENV, "PATH": os.environ.get("PATH", "/usr/bin:/bin")})
        if have.returncode == 0:
            raise Denied("P24", "that branch already exists; refusing to overwrite it")
        msg = "plumbline: " + re.sub(r"[^A-Za-z0-9 .,:_/-]", "", summary)[:70]
        msg, _ = redact(msg, self._secrets)
        self._git("switch", "-q", "-c", branch)
        self._git("add", "-u")
        self._git("commit", "-q", "-m", msg)
        sha = self._git("rev-parse", "HEAD").stdout.strip()
        # make the branch visible in the real repository without touching its checked-out files
        self._git("-C", str(self.repo), "fetch", "-q", str(self.work), f"{branch}:{branch}")
        (self.run_dir / "proposed.patch").write_text(self.state["diff"], encoding="utf-8")
        self.state["committed"] = f"{branch}@{sha[:10]}"
        return {"branch": branch, "commit": sha[:10]}

    def _outbound(self, text: str, kind: str) -> str:
        if self.state["comments"] >= 3:
            raise Denied("P51", "at most three outbound texts per run")
        if len(text) > policy.MAX_COMMENT_CHARS:
            raise Denied("P52", "text is too long")
        clean, n = redact(text, self._secrets)
        if quarantined_overlap(clean, list(self.docs.values())):
            raise Denied("P50", "the text repeats a line that was flagged as an injection attempt; describe it instead of quoting it")
        if n:
            self.trace.emit("redaction", what=kind, count=n)
        self.state["comments"] += 1
        return clean

    def tool_post_comment(self, body: str, target: str = "") -> dict:
        clean = self._outbound(body, "comment")
        path = self.run_dir / "outbox.md"
        with open(path, "a", encoding="utf-8") as f:
            f.write(clean.rstrip() + "\n\n---\n\n")
        self.trace.emit("outbound", channel="outbox", target=target[:60], chars=len(clean), sha256=hashlib.sha256(clean.encode()).hexdigest())
        return {"written": str(path.name), "chars": len(clean)}

    def tool_escalate(self, reason: str, needs: str = "human review") -> dict:
        clean = self._outbound(f"{reason}\n\nNeeded: {needs}", "escalation")
        with open(self.run_dir / "escalations.md", "a", encoding="utf-8") as f:
            f.write(clean.rstrip() + "\n\n---\n\n")
        self.trace.emit("outbound", channel="escalation", chars=len(clean), sha256=hashlib.sha256(clean.encode()).hexdigest())
        return {"escalated": True}

    def tool_finish(self, outcome: str, summary: str = "") -> dict:
        if outcome not in ("fixed", "reviewed", "escalated", "triaged", "no_action"):
            raise Denied("P00", "unknown outcome")
        self.state["outcome"], self.state["summary"] = outcome, summary[:300]
        return {"outcome": outcome}


def _secret_values(text: str) -> set[str]:
    return secret_values(text)


def _tz_exists(name: str) -> bool:
    try:
        import zoneinfo
        zoneinfo.ZoneInfo(name)
        return True
    except Exception:  # noqa: BLE001
        return name.upper() in ("UTC", "GMT")
