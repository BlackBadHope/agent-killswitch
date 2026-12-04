"""Localhost Web UI dashboard and HTTP API for agent-killswitch.

All dynamic values in the dashboard are rendered via textContent (zero innerHTML
interpolation) to prevent stored XSS through audit reasons or vendor metadata.
"""

from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

from . import ancestry, breakglass, core

HTML_DASHBOARD = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>agent-killswitch — Local Control Dashboard</title>
  <style>
    :root {
      --bg: #090b0f;
      --card: #131822;
      --border: #222a38;
      --text: #e6edf5;
      --muted: #8b97a8;
      --green: #10b981;
      --red: #ef4444;
      --mono: ui-monospace, "JetBrains Mono", SFMono-Regular, Menlo, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg); color: var(--text); font-family: var(--sans);
      padding: 28px; max-width: 920px; margin: 0 auto;
    }
    header {
      display: flex; justify-content: space-between; align-items: center;
      padding-bottom: 16px; margin-bottom: 24px; border-bottom: 1px solid var(--border); gap: 12px;
    }
    h1 { font-size: 19px; letter-spacing: -0.02em; }
    .sub { color: var(--muted); font-size: 13px; margin-top: 4px; }
    .badge {
      font-family: var(--mono); font-size: 11.5px; font-weight: 700;
      padding: 5px 10px; border-radius: 4px; border: 1px solid;
    }
    .badge-ok { background: rgba(16,185,129,.12); color: var(--green); border-color: rgba(16,185,129,.4); }
    .badge-danger { background: rgba(239,68,68,.12); color: var(--red); border-color: rgba(239,68,68,.4); }
    .panic-box {
      background: rgba(239,68,68,.08); border: 1px solid rgba(239,68,68,.5); border-radius: 8px;
      padding: 20px; margin-bottom: 24px; display: flex; justify-content: space-between;
      align-items: center; gap: 16px;
    }
    .panic-box h2 { font-size: 15px; color: var(--red); margin-bottom: 4px; font-family: var(--mono); }
    .panic-box p { font-size: 13px; color: var(--muted); }
    .btn {
      border: none; border-radius: 6px; padding: 10px 18px;
      font-weight: 700; font-size: 13.5px; cursor: pointer; font-family: var(--sans);
    }
    .btn-panic { background: var(--red); color: #fff; }
    .btn-resume { background: var(--green); color: #04130d; }
    .sec-title {
      font-family: var(--mono); font-size: 12px; text-transform: uppercase;
      letter-spacing: .06em; color: var(--muted); margin-bottom: 12px;
    }
    .grid {
      display: grid; grid-template-columns: repeat(auto-fill, minmax(360px, 1fr));
      gap: 12px; margin-bottom: 24px;
    }
    .card {
      background: var(--card); border: 1px solid var(--border); border-radius: 8px;
      padding: 14px 16px; display: flex; justify-content: space-between; align-items: center; gap: 12px;
    }
    .card.disabled { opacity: .65; border-color: rgba(239,68,68,.35); }
    .v-title { font-size: 14.5px; font-weight: 600; }
    .v-id { font-family: var(--mono); font-size: 11.5px; color: var(--muted); margin-top: 2px; }
    .v-reason { font-size: 12px; color: #93c5fd; margin-top: 4px; word-break: break-word; }
    .switch { position: relative; display: inline-block; width: 48px; height: 26px; flex-shrink: 0; }
    .switch input { opacity: 0; width: 0; height: 0; }
    .slider {
      position: absolute; cursor: pointer; inset: 0;
      background: #334155; border-radius: 26px; transition: .2s;
    }
    .slider:before {
      position: absolute; content: ""; height: 20px; width: 20px;
      left: 3px; bottom: 3px; background: #fff; border-radius: 50%; transition: .2s;
    }
    input:checked + .slider { background: var(--green); }
    input:checked + .slider:before { transform: translateX(22px); }
    input:disabled + .slider { opacity: .4; cursor: not-allowed; }
    .audit-box { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 16px; }
    .log-list {
      font-family: var(--mono); font-size: 12px; max-height: 210px;
      overflow-y: auto; color: #cbd5e1; display: grid; gap: 6px;
    }
    .log-entry { padding-bottom: 6px; border-bottom: 1px solid rgba(255,255,255,.05); word-break: break-word; }
    .log-entry.block { color: var(--red); }
    .notice { font-family: var(--mono); font-size: 12px; color: var(--red); margin-bottom: 12px; min-height: 16px; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>agent-killswitch</h1>
      <div class="sub">Local OS-enforced emergency stop for AI coding agents</div>
    </div>
    <div id="masterBadge" class="badge badge-ok">NORMAL</div>
  </header>

  <div class="notice" id="notice"></div>

  <div class="panic-box">
    <div>
      <h2 id="panicHeader">MASTER KILLSWITCH</h2>
      <p id="panicDesc">Immediately block all AI agents from gated scripts, SSH, secrets, and hooks.</p>
    </div>
    <div id="panicAction"></div>
  </div>

  <div class="sec-title">Per-Vendor Toggles</div>
  <div class="grid" id="vendorGrid"></div>

  <div class="sec-title">Break-Glass (vendor-agnostic, OFF by default)</div>
  <div class="panic-box" id="bgBox"></div>

  <div class="audit-box">
    <div class="sec-title">Recent Security Audit Events</div>
    <div class="log-list" id="auditList"></div>
  </div>

  <script>
    let currentState = null;

    function setNotice(msg) {
      document.getElementById("notice").textContent = msg || "";
    }

    async function loadStatus() {
      try {
        const res = await fetch("/api/status");
        currentState = await res.json();
        render();
      } catch (err) {
        setNotice("Failed to fetch status: " + err);
      }
    }

    function render() {
      if (!currentState) return;
      const isPanic = Boolean(currentState.master_panic);
      const badge = document.getElementById("masterBadge");
      const panicHeader = document.getElementById("panicHeader");
      const panicAction = document.getElementById("panicAction");
      panicAction.textContent = "";

      const btn = document.createElement("button");
      if (isPanic) {
        badge.className = "badge badge-danger";
        badge.textContent = "ALL AGENTS BLOCKED";
        panicHeader.textContent = "MASTER PANIC ACTIVE";
        btn.className = "btn btn-resume";
        btn.textContent = "Resume Access";
        btn.addEventListener("click", () => togglePanic(false));
      } else {
        badge.className = "badge badge-ok";
        badge.textContent = "NORMAL";
        panicHeader.textContent = "MASTER KILLSWITCH";
        btn.className = "btn btn-panic";
        btn.textContent = "PANIC STOP";
        btn.addEventListener("click", () => togglePanic(true));
      }
      panicAction.appendChild(btn);
      renderBreakGlass();

      const grid = document.getElementById("vendorGrid");
      grid.textContent = "";
      for (const [key, v] of Object.entries(currentState.vendors || {})) {
        const card = document.createElement("div");
        const active = Boolean(v.enabled) && !isPanic;
        card.className = "card" + (active ? "" : " disabled");

        const info = document.createElement("div");
        const title = document.createElement("div");
        title.className = "v-title";
        title.textContent = v.title || key;
        const vid = document.createElement("div");
        vid.className = "v-id";
        vid.textContent = "vendor: " + key;
        const reason = document.createElement("div");
        reason.className = "v-reason";
        reason.textContent = v.reason || "";
        info.append(title, vid, reason);

        const label = document.createElement("label");
        label.className = "switch";
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.checked = Boolean(v.enabled);
        cb.disabled = isPanic;
        cb.addEventListener("change", () => toggleVendor(key, cb.checked));
        const slider = document.createElement("span");
        slider.className = "slider";
        label.append(cb, slider);

        card.append(info, label);
        grid.appendChild(card);
      }

      const logList = document.getElementById("auditList");
      logList.textContent = "";
      const logs = currentState.logs || [];
      if (!logs.length) {
        const empty = document.createElement("div");
        empty.className = "log-entry";
        empty.textContent = "No audit events recorded yet.";
        logList.appendChild(empty);
        return;
      }
      for (const entry of logs) {
        const row = document.createElement("div");
        const act = String(entry.action || "");
        const isBlock = act === "block" || act === "panic_triggered" || act === "web_denied" || act === "admin_denied";
        row.className = "log-entry" + (isBlock ? " block" : "");
        const ts = String(entry.ts || "").replace("T", " ").slice(0, 19);
        const vendor = entry.vendor ? " " + entry.vendor : "";
        const target = entry.target ? " @" + entry.target : "";
        const reason = entry.reason ? " - " + entry.reason : "";
        row.textContent = "[" + ts + "] " + act.toUpperCase() + ":" + vendor + target + reason;
        logList.appendChild(row);
      }
    }

    async function postAction(path, payload) {
      setNotice("");
      const res = await fetch(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        setNotice("Refused (" + res.status + "): " + (data.reason || "unauthorized"));
      }
      await loadStatus();
    }

    async function bgPost(body) {
      await postAction("/api/breakglass", body);
    }

    function renderBreakGlass() {
      const box = document.getElementById("bgBox");
      const bg = currentState.breakglass || { enabled: false, grants: {}, max_ttl_min: 120 };
      box.textContent = "";
      const info = document.createElement("div");
      info.textContent = (bg.enabled ? "ENABLED" : "OFF") + " - max TTL " + bg.max_ttl_min + " min" +
        (currentState.master_panic ? " - OVERRIDDEN BY MASTER PANIC" : "");
      box.appendChild(info);
      const b = document.createElement("button");
      b.className = "btn";
      b.textContent = bg.enabled ? "Turn OFF (clears grants)" : "Turn ON";
      b.addEventListener("click", () => bgPost({ op: bg.enabled ? "off" : "on" }));
      box.appendChild(b);
      Object.entries(bg.grants || {}).forEach(([v, g]) => {
        const row = document.createElement("div");
        row.textContent = v + " until " + g.expires_at + " (" + (g.reason || "") + ") ";
        const r = document.createElement("button");
        r.className = "btn";
        r.textContent = "Revoke";
        r.addEventListener("click", () => bgPost({ op: "revoke", vendor: v }));
        row.appendChild(r);
        box.appendChild(row);
      });
      if (bg.enabled) {
        const g = document.createElement("button");
        g.className = "btn";
        g.textContent = "Grant vendor...";
        g.addEventListener("click", () => {
          const vendor = prompt("Vendor name:");
          const ttl = parseInt(prompt("TTL minutes (max " + bg.max_ttl_min + "):", "30"), 10);
          const reason = prompt("Reason:");
          if (vendor && reason && ttl) bgPost({ op: "grant", vendor, ttl_min: ttl, reason });
        });
        box.appendChild(g);
      }
    }

    async function toggleVendor(vendor, enabled) {
      await postAction("/api/toggle", { vendor, enabled, reason: "Toggled via Web UI" });
    }

    async function togglePanic(activate) {
      if (activate && !confirm("Block ALL AI agents immediately?")) return;
      await postAction(activate ? "/api/panic" : "/api/resume", { reason: "Toggled via Web UI" });
    }

    loadStatus();
    setInterval(loadStatus, 2000);
  </script>
</body>
</html>
"""


class KillswitchHTTPHandler(BaseHTTPRequestHandler):
    """Localhost-only HTTP handler with Same-Origin and OS peer-PID checks."""

    def _send_json(self, code: int, doc: dict[str, Any]) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(json.dumps(doc, ensure_ascii=False).encode("utf-8"))

    def _same_origin(self) -> bool:
        port = self.server.server_address[1]
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if self.headers.get("Host", "") not in hosts:
            return False
        origin = self.headers.get("Origin")
        return origin is None or origin in {f"http://{h}" for h in hosts}

    def _client_actor(self) -> tuple[str, list[str]]:
        pid = ancestry.tcp_peer_pid(self.client_address[1], self.server.server_address[1])
        names = ancestry.get_process_ancestor_names(pid) if pid else []
        return ancestry.web_actor(names), names

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(HTML_DASHBOARD.encode("utf-8"))
            return

        if parsed.path == "/api/status":
            state = core.load_state(core.state_path(), allow_init=False)
            logs: list[dict[str, Any]] = []
            lpath = core.log_path()
            if lpath.exists():
                try:
                    lines = lpath.read_text(encoding="utf-8", errors="replace").splitlines()
                    for line in reversed(lines[-20:]):
                        try:
                            item = json.loads(line)
                            if isinstance(item, dict):
                                logs.append(core._sanitize_audit_value(item))
                        except ValueError:
                            continue
                except OSError:
                    logs = []
            state["logs"] = logs
            self._send_json(200, state)
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path not in ("/api/toggle", "/api/panic", "/api/resume", "/api/breakglass"):
            self.send_response(404)
            self.end_headers()
            return

        try:
            length = min(int(self.headers.get("Content-Length", 0) or 0), 65536)
        except ValueError:
            length = 0
        body = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(body.decode("utf-8"))
        except ValueError:
            payload = {}
        if not isinstance(payload, dict):
            payload = {}

        if not self._same_origin():
            core.log_audit_event("web_denied", {"path": parsed.path, "reason": "cross-origin or foreign Host"})
            self._send_json(403, {"status": "refused", "reason": "cross-origin request"})
            return

        actor, names = self._client_actor()
        if parsed.path == "/api/breakglass":
            self._handle_breakglass(payload, actor, names)
            return
        enabled = bool(payload.get("enabled", True))
        restoring = parsed.path == "/api/resume" or (parsed.path == "/api/toggle" and enabled)
        if restoring and actor != "owner":
            core.log_audit_event(
                "web_denied",
                {
                    "path": parsed.path,
                    "actor": actor,
                    "ancestors": names,
                    "reason": "restoring access is owner-only",
                },
            )
            self._send_json(
                403,
                {"status": "refused", "reason": f"restoring access is owner-only (caller detected as {actor})"},
            )
            return

        path = core.state_path()

        if parsed.path == "/api/toggle":
            vendor = str(payload.get("vendor", "")).lower().strip()
            reason = core._sanitize_audit_text(str(payload.get("reason", "Web UI toggle")), 200)
            toggled = False

            def _apply_toggle(state: dict[str, Any]) -> bool:
                nonlocal toggled
                if vendor not in state.get("vendors", {}):
                    return False
                state["vendors"][vendor]["enabled"] = enabled
                state["vendors"][vendor]["reason"] = reason
                state["vendors"][vendor]["updated_at"] = core.utc_now()
                toggled = True
                return True

            core.mutate_state(path, _apply_toggle, actor=f"{actor}-web-ui")
            if toggled:
                core.log_audit_event(
                    "vendor_toggle",
                    {"vendor": vendor, "enabled": enabled, "reason": reason, "actor": actor},
                )
        elif parsed.path == "/api/panic":
            note = core._sanitize_audit_text(str(payload.get("reason", "Triggered from Web UI")), 200)

            def _apply_web_panic(state: dict[str, Any]) -> None:
                state["master_panic"] = True
                state["note"] = note

            core.mutate_state(path, _apply_web_panic, actor=f"{actor}-web-ui", allow_init=True)
            core.log_audit_event("panic_triggered", {"reason": note, "actor": actor})
        else:
            note = core._sanitize_audit_text(str(payload.get("reason", "Resumed from Web UI")), 200)

            def _apply_web_resume(state: dict[str, Any]) -> None:
                state["master_panic"] = False
                state["note"] = note

            core.mutate_state(path, _apply_web_resume, actor=f"{actor}-web-ui", allow_init=True)
            core.log_audit_event("panic_cleared", {"reason": note, "actor": actor})

        self._send_json(200, {"status": "ok"})

    def _handle_breakglass(self, payload: dict[str, Any], actor: str, names: list[str]) -> None:
        op = str(payload.get("op", ""))
        if op not in ("on", "off", "grant", "revoke"):
            self._send_json(400, {"status": "error", "reason": "op must be on|off|grant|revoke"})
            return
        if op in ("on", "grant") and actor != "owner":
            core.log_audit_event(
                "web_denied",
                {"path": "/api/breakglass", "actor": actor, "ancestors": names, "reason": "open is owner-only"},
            )
            msg = f"break-glass open is owner-only (caller detected as {actor})"
            self._send_json(403, {"status": "refused", "reason": msg})
            return
        path = core.state_path()
        vendor = str(payload.get("vendor", "")).lower().strip()
        reason = core._sanitize_audit_text(str(payload.get("reason", "")), 200)
        result: dict[str, Any] = {}

        def _apply(state: dict[str, Any]) -> None:
            sec = breakglass.normalize(state)
            if op == "on":
                sec["enabled"] = True
            elif op == "off":
                sec["enabled"] = False
                sec["grants"] = {}
            elif op == "grant":
                if not sec["enabled"]:
                    raise core.KillswitchRefusedError("break-glass is OFF")
                if not core.VENDOR_NAME_RE.fullmatch(vendor) or not reason:
                    raise ValueError("valid vendor and reason are required")
                scopes = payload.get("scopes") or []
                if not isinstance(scopes, list):
                    raise ValueError("scopes must be a list")
                ttl = payload.get("ttl_min")
                if not isinstance(ttl, int) or isinstance(ttl, bool):
                    raise ValueError("ttl_min must be an integer")
                sec["grants"][vendor] = breakglass.make_grant(
                    sec, ttl_min=ttl, reason=reason, actor=actor, scopes=[str(x) for x in scopes]
                )
                result.update(sec["grants"][vendor])
            else:
                if vendor in ("", "*", "all"):
                    sec["grants"] = {}
                else:
                    sec["grants"].pop(vendor, None)

        try:
            core.mutate_state(path, _apply, actor=f"{actor}-web-ui")
        except (core.KillswitchRefusedError, ValueError) as exc:
            self._send_json(400, {"status": "refused", "reason": str(exc)})
            return
        event = {"on": "breakglass_enable", "off": "breakglass_disable"}.get(op, f"breakglass_{op}")
        core.log_audit_event(
            event,
            {"vendor": vendor, "reason": reason, "actor": actor, "expires_at": result.get("expires_at")},
        )
        self._send_json(200, {"status": "ok"})

    def log_message(self, format: str, *args: Any) -> None:
        return


def serve_dashboard(host: str = "127.0.0.1", port: int = 8787, state_override: str | None = None) -> int:
    if state_override:
        os.environ["AGENT_KILLSWITCH_STATE"] = state_override
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("agent-killswitch: refusing to bind dashboard on non-loopback address", file=sys.stderr)
        return 2
    server = ThreadingHTTPServer((host, port), KillswitchHTTPHandler)
    print(f"agent-killswitch dashboard listening on http://{host}:{server.server_address[1]}/")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nagent-killswitch dashboard stopped.")
    finally:
        server.server_close()
    return 0
