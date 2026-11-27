"""A small local page: live status, the audit trail, and the kill switch. Bound to 127.0.0.1 only."""

from __future__ import annotations

import html
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .audit import verify
from .config import Settings

PAGE = """<!doctype html><meta charset="utf-8"><title>Plumbline</title>
<style>
body{font:14px/1.45 system-ui,sans-serif;margin:0;background:#101418;color:#e6e9ec}
header{display:flex;gap:16px;align-items:center;padding:14px 22px;border-bottom:1px solid #2a323a}
h1{font-size:18px;margin:0}.state{padding:2px 10px;border-radius:10px;background:#24405a}
.state.running{background:#1f5a3a}.state.halted{background:#7a2323}
button{font:inherit;padding:6px 14px;border:0;border-radius:5px;cursor:pointer;background:#c0392b;color:#fff}
button.go{background:#2d6a4f}main{display:grid;grid-template-columns:1fr 1.4fr;gap:18px;padding:18px 22px}
section{background:#171d23;border:1px solid #2a323a;border-radius:6px;padding:12px 14px;min-height:120px}
h2{font-size:13px;margin:0 0 8px;color:#9fb0bf;text-transform:uppercase;letter-spacing:.05em}
.row{padding:4px 0;border-bottom:1px solid #222a31}.o-fixed{color:#6fcf97}.o-reviewed{color:#7fb2ff}
.o-escalated{color:#f2c94c}.o-killed,.o-rejected,.o-error{color:#ff7b72}
pre{margin:0;white-space:pre-wrap;word-break:break-word;font:12px/1.5 ui-monospace,monospace;max-height:70vh;overflow:auto}
.k-policy_denied{color:#ff7b72}.k-outbound{color:#7fb2ff}.k-killed{color:#ff7b72;font-weight:bold}
</style>
<header><h1>Plumbline</h1><span id="st" class="state">...</span><span id="cur"></span>
<span style="flex:1"></span><button id="kb" onclick="kill()">KILL</button><button class="go" onclick="resume()">Resume</button></header>
<main><section><h2>Runs</h2><div id="runs"></div></section><section><h2>Live audit trail</h2><pre id="tr"></pre></section></main>
<script>
const H={'X-Plumbline':'1'};
async function post(p){await fetch(p,{method:'POST',headers:H});poll()}
function kill(){post('/api/kill')}function resume(){post('/api/resume')}
function esc(s){return String(s).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))}
async function poll(){
 try{const s=await (await fetch('/api/status')).json();
  const st=document.getElementById('st');st.textContent=s.state;st.className='state '+s.state;
  document.getElementById('cur').textContent=s.current||'';
  document.getElementById('runs').innerHTML=(s.recent||[]).slice().reverse().map(r=>
   '<div class="row"><b>'+esc(r.event)+'</b> <span class="o-'+esc(r.outcome)+'">'+esc(r.outcome)+'</span><br><small>'+esc(r.summary||'')+' '+esc(r.committed||'')+'</small></div>').join('')||'nothing yet';
  const t=await (await fetch('/api/trace')).json();
  document.getElementById('tr').innerHTML=(t.lines||[]).map(l=>'<span class="k-'+esc(l.kind)+'">'+esc(l.text)+'</span>').join('\\n');
 }catch(e){}}
poll();setInterval(poll,700);
</script>"""


def _summ(rec: dict) -> str:
    d, k = rec.get("data", {}), rec["kind"]
    if k == "tool_call":
        return f"{rec['seq']:>3} call   {d.get('tool')} {json.dumps(d.get('args'))[:90]}"
    if k == "tool_result":
        return f"{rec['seq']:>3} result {d.get('tool')} ok={d.get('ok')}"
    if k == "policy_denied":
        return f"{rec['seq']:>3} DENIED {d.get('tool')} [{d.get('rule')}] {d.get('reason')}"
    if k == "document":
        return f"{rec['seq']:>3} doc    {d.get('name')} findings={len(d.get('findings', []))}"
    if k == "outbound":
        return f"{rec['seq']:>3} out    {d.get('channel')} {d.get('chars')} chars"
    return f"{rec['seq']:>3} {k} " + " ".join(f"{a}={str(b)[:40]}" for a, b in list(d.items())[:3])


def latest_trace_lines(home: Path, limit: int = 60) -> list[dict]:
    runs = home / "runs"
    if not runs.is_dir():
        return []
    dirs = sorted((p for p in runs.iterdir() if (p / "trace.jsonl").exists()), key=lambda p: (p / "trace.jsonl").stat().st_mtime)
    if not dirs:
        return []
    out = [{"kind": "run", "text": f"-- {dirs[-1].name}"}]
    for line in (dirs[-1] / "trace.jsonl").read_text(encoding="utf-8").splitlines()[-limit:]:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        out.append({"kind": rec["kind"], "text": _summ(rec)})
    return out


def make_handler(settings: Settings, port_holder: dict):
    home = settings.home
    kill_file = home / "KILL"

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # quiet
            pass

        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").split(":")[0]
            return host in ("127.0.0.1", "localhost")

        def _send(self, code, body: bytes, ctype="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if not self._host_ok():
                return self._send(403, b'{"error":"bad host"}')
            if self.path in ("/", "/index.html"):
                return self._send(200, PAGE.encode(), "text/html; charset=utf-8")
            if self.path == "/api/status":
                p = home / "status.json"
                data = json.loads(p.read_text()) if p.exists() else {"state": "not started", "recent": []}
                data["kill_file"] = kill_file.exists()
                return self._send(200, json.dumps(data).encode())
            if self.path == "/api/trace":
                return self._send(200, json.dumps({"lines": latest_trace_lines(home)}).encode())
            self._send(404, b'{"error":"not found"}')

        def do_POST(self):
            # a page on another site must not be able to throw or clear the switch
            if not self._host_ok() or self.headers.get("X-Plumbline") != "1":
                return self._send(403, b'{"error":"forbidden"}')
            origin = self.headers.get("Origin")
            if origin and origin.split("://")[-1].split(":")[0] not in ("127.0.0.1", "localhost"):
                return self._send(403, b'{"error":"forbidden"}')
            if self.path == "/api/kill":
                kill_file.write_text("killed from the monitor\n")
                return self._send(200, b'{"ok":true}')
            if self.path == "/api/resume":
                kill_file.unlink(missing_ok=True)
                return self._send(200, b'{"ok":true}')
            self._send(404, b'{"error":"not found"}')

    return H


def serve(settings: Settings, port: int | None = None, background: bool = False):
    port = port if port is not None else settings.monitor_port
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(settings, {}))
    if background:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv
    srv.serve_forever()
