"""Break-Glass: vendor-agnostic, default-OFF, time-bounded emergency grants (real policy, no mocks)."""

from __future__ import annotations

import http.client
import json
import os
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from agent_killswitch import ancestry, breakglass, core, mcp_server, web

VENDORS = ["claude", "codex", "antigravity", "cursor", "windsurf", "aider", "opencode", "grok", "acme-custom"]


class BreakGlassTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.state = d / "state.json"
        self.log = d / "audit.jsonl"
        self._env = {k: os.environ.get(k) for k in ("AGENT_KILLSWITCH_STATE", "AGENT_KILLSWITCH_LOG", "LLM_VENDOR")}
        os.environ["AGENT_KILLSWITCH_STATE"] = str(self.state)
        os.environ["AGENT_KILLSWITCH_LOG"] = str(self.log)
        os.environ.pop("LLM_VENDOR", None)
        self._detect = ancestry.detect_vendor
        self.actor("owner")
        core.main(["init"])

    def tearDown(self) -> None:
        ancestry.detect_vendor = self._detect
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def actor(self, name: str) -> None:
        ancestry.detect_vendor = lambda *a, **k: name

    def st(self) -> dict:
        return json.loads(self.state.read_text(encoding="utf-8"))

    def events(self) -> list[str]:
        if not self.log.exists():
            return []
        return [json.loads(x)["action"] for x in self.log.read_text(encoding="utf-8").splitlines() if x.strip()]

    def check(self, vendor: str, action: str = "any") -> bool:
        return core.is_allowed(vendor=vendor, action=action, state_file=self.state)[0]

    def test_default_off_and_schema(self) -> None:
        self.assertEqual(self.st()["breakglass"], {"enabled": False, "max_ttl_min": 120, "grants": {}})

    def test_legacy_config_without_section_loads_off(self) -> None:
        data = self.st()
        del data["breakglass"]
        self.state.write_text(json.dumps(data), encoding="utf-8")
        s = core.load_state(self.state)
        self.assertFalse(s["breakglass"]["enabled"])
        self.assertTrue(self.check("claude"))

    def test_off_denies_even_with_grants_present(self) -> None:
        core.main(["breakglass", "on"])
        core.main(["off", "claude"])
        core.main(["breakglass", "grant", "claude", "--ttl", "10", "--reason", "t"])
        data = self.st()
        data["breakglass"]["enabled"] = False
        self.state.write_text(json.dumps(data), encoding="utf-8")
        self.assertFalse(self.check("claude"))

    def test_grant_requires_enabled_and_reason_and_ttl_bounds(self) -> None:
        def grant(ttl: str) -> int:
            return core.main(["breakglass", "grant", "claude", "--ttl", ttl, "--reason", "x"])

        self.assertEqual(grant("5"), core.EXIT_REFUSED)
        core.main(["breakglass", "on"])
        self.assertEqual(grant("121"), core.EXIT_REFUSED)
        self.assertEqual(grant("0"), core.EXIT_REFUSED)
        self.assertEqual(grant("5"), 0)

    def test_many_vendors_independent_grants(self) -> None:
        core.main(["breakglass", "on"])
        for v in VENDORS:
            core.main(["off", v])
        granted = VENDORS[::2]
        for v in granted:
            self.assertEqual(core.main(["breakglass", "grant", v, "--ttl", "30", "--reason", "incident"]), 0)
        for v in VENDORS:
            self.assertEqual(self.check(v), v in granted, v)

    def test_master_panic_always_overrides(self) -> None:
        core.main(["breakglass", "on"])
        core.main(["off", "codex"])
        core.main(["breakglass", "grant", "codex", "--ttl", "30", "--reason", "r"])
        self.assertTrue(self.check("codex"))
        core.main(["panic"])
        self.assertFalse(self.check("codex"))
        ok, why = breakglass.evaluate(self.st(), "codex", "any")
        self.assertFalse(ok)
        self.assertIn("master_panic", why)

    def test_expiry_fails_closed(self) -> None:
        core.main(["breakglass", "on"])
        core.main(["off", "grok"])
        core.main(["breakglass", "grant", "grok", "--ttl", "1", "--reason", "r"])
        s = self.st()
        self.assertTrue(breakglass.evaluate(s, "grok", "any")[0])
        later = datetime.now(timezone.utc) + timedelta(minutes=2)
        ok, why = breakglass.evaluate(s, "grok", "any", now=later)
        self.assertFalse(ok)
        self.assertIn("expired", why)
        s["breakglass"]["grants"]["grok"]["expires_at"] = "garbage"
        self.state.write_text(json.dumps(s), encoding="utf-8")
        self.assertFalse(self.check("grok"))

    def test_handedited_far_future_expiry_denied(self) -> None:
        core.main(["breakglass", "on"])
        core.main(["off", "grok"])
        core.main(["breakglass", "grant", "grok", "--ttl", "10", "--reason", "r"])
        s = self.st()
        self.assertTrue(self.check("grok"))
        s["breakglass"]["grants"]["grok"]["expires_at"] = "2036-01-01T00:00:00Z"
        self.state.write_text(json.dumps(s), encoding="utf-8")
        self.assertFalse(self.check("grok"))
        _, why = breakglass.evaluate(s, "grok", "any")
        self.assertIn("max_ttl_min", why)

    def test_scope_narrowing(self) -> None:
        core.main(["breakglass", "on"])
        core.main(["off", "cursor"])
        core.main(["breakglass", "grant", "cursor", "--ttl", "10", "--reason", "r", "--scope", "git_push"])
        self.assertTrue(self.check("cursor", "git_push"))
        self.assertFalse(self.check("cursor", "secrets"))
        self.assertFalse(self.check("cursor", "any"))

    def test_scope_disabled_bypassed_only_with_grant(self) -> None:
        core.main(["breakglass", "on"])
        s = self.st()
        s["scopes"]["deploy"] = False
        self.state.write_text(json.dumps(s), encoding="utf-8")
        self.assertFalse(self.check("aider", "deploy"))
        core.main(["breakglass", "grant", "aider", "--ttl", "10", "--reason", "r"])
        self.assertTrue(self.check("aider", "deploy"))
        self.assertFalse(self.check("claude", "deploy"))

    def test_unknown_llm_never_bypassed(self) -> None:
        core.main(["breakglass", "on"])
        core.main(["breakglass", "grant", "unknown_llm", "--ttl", "10", "--reason", "r"])
        self.assertFalse(self.check("unknown_llm"))

    def test_agents_cannot_open_but_can_close(self) -> None:
        self.actor("claude")
        self.assertEqual(core.main(["breakglass", "on"]), core.EXIT_REFUSED)
        self.assertFalse(self.st()["breakglass"]["enabled"])
        self.actor("owner")
        core.main(["breakglass", "on"])
        core.main(["breakglass", "grant", "codex", "--ttl", "10", "--reason", "r"])
        self.actor("codex")
        rc = core.main(["breakglass", "grant", "codex", "--ttl", "99", "--reason", "self"])
        self.assertEqual(rc, core.EXIT_REFUSED)
        self.assertEqual(core.main(["breakglass", "revoke", "--all"]), 0)
        self.assertEqual(self.st()["breakglass"]["grants"], {})
        self.assertEqual(core.main(["breakglass", "off"]), 0)

    def test_off_clears_grants_and_revoke(self) -> None:
        core.main(["breakglass", "on"])
        core.main(["breakglass", "grant", "claude", "--ttl", "10", "--reason", "r"])
        core.main(["breakglass", "grant", "codex", "--ttl", "10", "--reason", "r"])
        core.main(["breakglass", "revoke", "claude"])
        self.assertEqual(list(self.st()["breakglass"]["grants"]), ["codex"])
        core.main(["breakglass", "off"])
        self.assertEqual(self.st()["breakglass"]["grants"], {})

    def test_audit_events(self) -> None:
        core.main(["breakglass", "on"])
        core.main(["off", "windsurf"])
        core.main(["breakglass", "grant", "windsurf", "--ttl", "10", "--reason", "r"])
        self.check("windsurf")
        core.main(["breakglass", "revoke", "windsurf"])
        core.main(["breakglass", "off"])
        ev = self.events()
        for name in (
            "breakglass_enable", "breakglass_grant", "breakglass_allow",
            "breakglass_revoke", "breakglass_disable",
        ):
            self.assertIn(name, ev)

    def test_status_json(self) -> None:
        import contextlib
        import io

        core.main(["breakglass", "on"])
        core.main(["breakglass", "grant", "claude", "--ttl", "10", "--reason", "r"])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(core.main(["breakglass", "status", "--json"]), 0)
        doc = json.loads(buf.getvalue())
        self.assertTrue(doc["enabled"])
        self.assertEqual(doc["grants"]["claude"]["status"], "active")

    def test_mcp_cannot_open_breakglass(self) -> None:
        for name in ("breakglass", "killswitch_breakglass_grant", "break-glass"):
            self.assertTrue(mcp_server._is_restore_attempt(name))


class BreakGlassWebTests(BreakGlassTests):
    """Same fixtures, exercising the real Web UI endpoint (live HTTP server)."""

    def setUp(self) -> None:
        super().setUp()
        self._orig_web_actor = ancestry.web_actor
        self.server = web.ThreadingHTTPServer(("127.0.0.1", 0), web.KillswitchHTTPHandler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        ancestry.web_actor = self._orig_web_actor
        super().tearDown()

    def post(self, payload: dict) -> int:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request("POST", "/api/breakglass", body=json.dumps(payload).encode(),
                         headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            resp.read()
            return resp.status
        finally:
            conn.close()

    def test_web_flow_and_owner_only(self) -> None:
        ancestry.web_actor = lambda names: "claude"
        self.assertEqual(self.post({"op": "on"}), 403)
        ancestry.web_actor = lambda names: "owner"
        self.assertEqual(self.post({"op": "grant", "vendor": "x1", "ttl_min": 5, "reason": "r"}), 400)
        self.assertEqual(self.post({"op": "on"}), 200)
        self.assertEqual(self.post({"op": "grant", "vendor": "x1", "ttl_min": 500, "reason": "r"}), 400)
        self.assertEqual(self.post({"op": "grant", "vendor": "x1", "ttl_min": 5, "reason": "r"}), 200)
        self.assertIn("x1", self.st()["breakglass"]["grants"])
        ancestry.web_actor = lambda names: "claude"
        self.assertEqual(self.post({"op": "revoke", "vendor": "x1"}), 200)
        self.assertEqual(self.st()["breakglass"]["grants"], {})
        self.assertEqual(self.post({"op": "bogus"}), 400)


if __name__ == "__main__":
    unittest.main()
