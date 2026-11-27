"""python -m plumbline <command>"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from pathlib import Path

from .audit import verify
from .config import Settings, load_dotenv
from .killswitch import KillSwitch


def main(argv=None) -> int:
    load_dotenv()
    ap = argparse.ArgumentParser(prog="plumbline", description="Unattended first responder for CI failures, pull requests and issues.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("watch", help="watch <home>/inbox and handle events until stopped")
    w.add_argument("--monitor", action="store_true", help="also serve the local monitor page")
    w.add_argument("--once", action="store_true", help="drain the inbox and exit")
    r = sub.add_parser("run", help="handle one event bundle directory")
    r.add_argument("bundle")
    sub.add_parser("serve", help="serve only the monitor page")
    k = sub.add_parser("kill", help="throw the kill switch (cancels the running event, halts the watcher)")
    k.add_argument("--clear", action="store_true", help="clear the switch and resume")
    sub.add_parser("isolation", help="print which test sandbox this machine will use: bwrap, userns or rlimit")
    sub.add_parser("status", help="print the watcher status")
    v = sub.add_parser("verify", help="check the hash chain of one or more trace files")
    v.add_argument("trace", nargs="+")
    b = sub.add_parser("build-demo", help="build the demo repositories, events and project registry")
    b.add_argument("dir")
    s = sub.add_parser("send", help="drop a demo event into the inbox: send <demo-dir> <scenario>")
    s.add_argument("demo_dir")
    s.add_argument("scenario")
    a = ap.parse_args(argv)
    st = Settings()

    if a.cmd == "verify":
        bad = 0
        for t in a.trace:
            ok, msg = verify(Path(t))
            print(("OK " if ok else "BROKEN ") + (f"{t}: " if len(a.trace) > 1 else "") + msg)
            bad += 0 if ok else 1
        return 1 if bad else 0
    if a.cmd == "isolation":
        from .sandbox import detect_isolation
        print(detect_isolation())
        return 0
    if a.cmd == "build-demo":
        from .scenarios import build
        print(build(Path(a.dir)))
        return 0
    st.ensure()
    if a.cmd == "kill":
        kf = st.home / "KILL"
        if a.clear:
            kf.unlink(missing_ok=True)
            print("cleared")
        else:
            kf.write_text("killed from the command line\n")
            print("kill switch thrown")
        return 0
    if a.cmd == "status":
        p = st.home / "status.json"
        print(p.read_text() if p.exists() else '{"state": "not started"}')
        return 0
    if a.cmd == "send":
        src = Path(a.demo_dir) / "events" / a.scenario
        if not src.is_dir():
            print("no such scenario", file=sys.stderr)
            return 2
        inbox = st.home / "inbox"
        inbox.mkdir(parents=True, exist_ok=True)
        tmp = inbox / f".incoming-{a.scenario}"
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.copytree(src, tmp)
        tmp.rename(inbox / f"{a.scenario}-{int(time.time())}")   # rename is atomic: no half-written bundles
        print("queued", a.scenario)
        return 0
    kill = KillSwitch(st.home)
    if a.cmd == "run":
        from .agent import run_event
        res = run_event(Path(a.bundle), st, kill)
        print(json.dumps(res, indent=2))
        return 0 if res["outcome"] not in ("error",) else 1
    if a.cmd == "serve":
        from .monitor import serve
        print(f"monitor on http://127.0.0.1:{st.monitor_port}")
        serve(st)
        return 0
    if a.cmd == "watch":
        from .watcher import Watcher
        if a.monitor:
            from .monitor import serve
            serve(st, background=True)
            print(f"monitor on http://127.0.0.1:{st.monitor_port}", flush=True)
        print(f"watching {st.home / 'inbox'} (planner: {st.planner}); Ctrl-C or `python -m plumbline kill` to stop", flush=True)
        Watcher(st, kill).run_forever(once=a.once)
        return 0
    return 2
