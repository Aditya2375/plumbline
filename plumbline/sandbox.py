"""Run a project's test suite in a throwaway copy with no network, a time limit and resource limits.

Isolation ladder, strongest first:
  bwrap       bubblewrap: read-only system, only the work copy writable, no network, new session
  userns      unshare -rn: user and network namespaces, resource limits
  rlimit      resource limits and a scrubbed environment only (no network isolation)

The last level is used only for projects the operator marked `trusted_tests` in projects.json. For any
other project the tests are not run and the agent has to say so.
"""

from __future__ import annotations

import json
import os
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from .killswitch import KillSwitch

RUNNER = Path(__file__).with_name("_runner.py")
OUTPUT_CAP = 64 * 1024


@dataclass
class RunResult:
    isolation: str
    returncode: int = -1
    timed_out: bool = False
    killed: bool = False
    stderr: str = ""
    summary: dict = field(default_factory=dict)
    seconds: float = 0.0
    refused: str = ""


def detect_isolation() -> str:
    if shutil.which("bwrap") and _probe(["bwrap", "--unshare-all", "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev", "/usr/bin/true"]):
        return "bwrap"
    if shutil.which("unshare") and _probe(["unshare", "-rn", "true"]):
        return "userns"
    return "rlimit"


def _probe(cmd: list[str]) -> bool:
    try:
        return subprocess.run(cmd, capture_output=True, timeout=5).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _limits(new_session: bool = True):
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    resource.setrlimit(resource.RLIMIT_FSIZE, (20 * 1024 * 1024,) * 2)
    try:
        resource.setrlimit(resource.RLIMIT_AS, (1536 * 1024 * 1024,) * 2)
    except (ValueError, OSError):
        pass
    if new_session:
        os.setsid()


def _bwrap_cmd(work: Path, result_dir: Path, env: dict[str, str]) -> list[str]:
    cmd = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv"]
    for d in ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/alternatives", "/etc/ld.so.cache", "/etc/localtime", "/usr/share/zoneinfo"):
        if os.path.exists(d):
            cmd += ["--ro-bind", d, d]
    py = Path(sys.executable).resolve()
    for p in {Path(sys.prefix).resolve(), Path(getattr(sys, "base_prefix", sys.prefix)).resolve(), py.parent}:
        if not str(p).startswith("/usr") and p != Path("/"):
            cmd += ["--ro-bind", str(p), str(p)]
    cmd += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--ro-bind", str(RUNNER), "/opt/_runner.py",
            "--bind", str(work), "/work", "--bind", str(result_dir), "/out", "--chdir", "/work"]
    for k, v in env.items():
        cmd += ["--setenv", k, v]
    return cmd + [str(py), "-B", "/opt/_runner.py", "/out/result.json"]


def run_tests(work: Path, kill: KillSwitch, *, timeout: int = 60, env_extra: dict[str, str] | None = None,
              trusted: bool = False, isolation: str | None = None) -> RunResult:
    iso = isolation or detect_isolation()
    if iso == "rlimit" and not trusted:
        return RunResult(isolation=iso, refused="no sandbox available and this project's tests are not marked trusted")
    env = {"PATH": "/usr/bin:/bin", "HOME": "/tmp", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0"}
    env.update(env_extra or {})
    result_dir = Path(tempfile.mkdtemp(prefix="plumbline-out-"))
    os.chmod(result_dir, 0o777)
    py = str(Path(sys.executable).resolve())
    try:
        if iso == "bwrap":
            cmd, cwd, penv = _bwrap_cmd(Path(work).resolve(), result_dir, env), None, {}
        else:
            base = [py, "-B", str(RUNNER), str(result_dir / "result.json")]
            cmd = (["unshare", "-rn", "--"] if iso == "userns" else []) + base
            cwd, penv = str(work), env
            penv["PATH"] = os.environ.get("PATH", "/usr/bin:/bin")
        t0 = time.time()
        proc = subprocess.Popen(cmd, cwd=cwd, env=penv or None, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                preexec_fn=(lambda: _limits(False)) if iso == "bwrap" else _limits,
                                start_new_session=(iso == "bwrap"))
        out: dict[str, bytes] = {"o": b"", "e": b""}

        def drain(stream, key):
            out[key] = stream.read(OUTPUT_CAP) or b""
            stream.read()

        threads = [threading.Thread(target=drain, args=(proc.stdout, "o"), daemon=True),
                   threading.Thread(target=drain, args=(proc.stderr, "e"), daemon=True)]
        for t in threads:
            t.start()
        res = RunResult(isolation=iso)
        while proc.poll() is None:
            if kill.is_set():
                res.killed = True
                _kill_group(proc)
                break
            if time.time() - t0 > timeout:
                res.timed_out = True
                _kill_group(proc)
                break
            time.sleep(0.05)
        proc.wait()
        for t in threads:
            t.join(1)
        for st in (proc.stdout, proc.stderr):
            try:
                st.close()
            except OSError:
                pass
        res.returncode = proc.returncode
        res.seconds = round(time.time() - t0, 2)
        res.stderr = out["e"].decode("utf-8", "replace")[-2000:]
        rf = result_dir / "result.json"
        if rf.exists() and not (res.killed or res.timed_out):
            try:
                res.summary = json.loads(rf.read_text(encoding="utf-8"))
            except ValueError:
                res.summary = {"ok": False, "rows": [], "load_error": "result file was not valid JSON"}
        return res
    finally:
        shutil.rmtree(result_dir, ignore_errors=True)


def _kill_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        try:
            proc.kill()
        except ProcessLookupError:
            pass
