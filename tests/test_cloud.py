"""Unit tests for Cloud Control Plane PANIC sync (`cloud.py`, `cloud-sync`, and `check`)."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from agent_killswitch import ancestry, cloud, core


class CloudSyncTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.state = self.dir / "state.json"
        self.log = self.dir / "audit.jsonl"
        self._env_keys = (
            "AGENT_KILLSWITCH_STATE",
            "AGENT_KILLSWITCH_LOG",
            "AGENT_KILLSWITCH_CLOUD_CACHE",
            "INTEGRITY_CLOUD_URL",
            "INTEGRITY_LICENSE_KEY",
            "INTEGRITY_CLOUD_TTL",
        )
        self._saved_env = {k: os.environ.get(k) for k in self._env_keys}
        os.environ["AGENT_KILLSWITCH_STATE"] = str(self.state)
        os.environ["AGENT_KILLSWITCH_LOG"] = str(self.log)
        for k in (
            "AGENT_KILLSWITCH_CLOUD_CACHE",
            "INTEGRITY_CLOUD_URL",
            "INTEGRITY_LICENSE_KEY",
            "INTEGRITY_CLOUD_TTL",
        ):
            os.environ.pop(k, None)
        self._orig_detect = ancestry.detect_vendor

    def tearDown(self) -> None:
        ancestry.detect_vendor = self._orig_detect
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def as_actor(self, actor: str) -> None:
        ancestry.detect_vendor = lambda *a, **k: actor

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = core.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_cloud_panic_latches_local_state_and_blocks_check(self) -> None:
        self.as_actor("claude")
        calls: list[tuple[str, str, float]] = []

        def fake_fetcher(url: str, key: str, timeout: float) -> dict:
            calls.append((url, key, timeout))
            return {
                "ok": True,
                "tenant_id": "ten_123",
                "state": {
                    "schema": "integrity-fleet-killswitch/v1",
                    "version": 4,
                    "master_panic": True,
                    "reason": "Dashboard Red Button Pressed",
                    "disabled_vendors": ["codex"],
                    "disabled_scopes": ["deploy"],
                    "updated_utc": "2026-11-29T12:00:00Z",
                    "updated_by": "owner:web",
                },
            }

        with mock.patch.object(cloud, "default_cloud_fetcher", side_effect=fake_fetcher):
            rc, out, _ = self._run_cli(
                [
                    "cloud-sync",
                    "--cloud-url",
                    "https://integrity.subnet.zp.ua",
                    "--license-key",
                    "IHA-secret-test-key",
                    "--json",
                ]
            )
        self.assertEqual(rc, 0)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["latched_local_panic"])
        self.assertEqual(calls[0][0], "https://integrity.subnet.zp.ua")
        self.assertEqual(calls[0][1], "IHA-secret-test-key")
        self.assertEqual(calls[0][2], cloud.DEFAULT_CLOUD_TIMEOUT)

        # License key must NEVER be persisted in stdout or cloud_cache.json
        self.assertNotIn("IHA-secret-test-key", out)
        cache_file = self.state.with_name("cloud_cache.json")
        self.assertTrue(cache_file.is_file())
        self.assertNotIn("IHA-secret-test-key", cache_file.read_text(encoding="utf-8"))

        # Local state.json is now latched with master_panic=True
        local_state = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertTrue(local_state["master_panic"])
        self.assertIn("Dashboard Red Button Pressed", local_state["note"])

        # Subsequent offline `check` (even with zero cloud env vars) is REFUSED!
        rc_chk, chk_out, _ = self._run_cli(["check", "--hook-format", "claude"])
        self.assertEqual(rc_chk, core.EXIT_HOOK_BLOCK)
        self.assertEqual(json.loads(chk_out)["decision"], "block")

    def test_cloud_disabled_vendors_and_scopes_cached_with_ttl_and_offline_fallback(self) -> None:
        self.as_actor("claude")
        fetch_count = 0

        def fetcher_ok(url: str, key: str, timeout: float) -> dict:
            nonlocal fetch_count
            fetch_count += 1
            return {
                "ok": True,
                "tenant_id": "ten_456",
                "state": {
                    "master_panic": False,
                    "reason": "",
                    "disabled_vendors": ["codex"],
                    "disabled_scopes": ["deploy"],
                    "version": 2,
                },
            }

        os.environ["INTEGRITY_CLOUD_URL"] = "https://integrity.subnet.zp.ua"
        os.environ["INTEGRITY_LICENSE_KEY"] = "IHA-key-ttl"
        os.environ["INTEGRITY_CLOUD_TTL"] = "60"

        with mock.patch.object(cloud, "default_cloud_fetcher", side_effect=fetcher_ok):
            # claude + ssh -> allowed (1st fetch populates cache)
            allowed, _ = core.is_allowed(action="ssh", state_file=self.state, cloud_fetcher=fetcher_ok)
            self.assertTrue(allowed)
            self.assertEqual(fetch_count, 1)

            # claude + deploy -> blocked by remote disabled_scopes (uses TTL cache, no 2nd fetch!)
            allowed_deploy, reason_deploy = core.is_allowed(
                action="deploy",
                state_file=self.state,
                cloud_fetcher=fetcher_ok,
            )
            self.assertFalse(allowed_deploy)
            self.assertIn("CLOUD SCOPE DISABLED", reason_deploy)
            self.assertEqual(fetch_count, 1)

            # codex + ssh -> blocked by remote disabled_vendors (still cached)
            self.as_actor("codex")
            allowed_codex, reason_codex = core.is_allowed(
                action="ssh",
                state_file=self.state,
                cloud_fetcher=fetcher_ok,
            )
            self.assertFalse(allowed_codex)
            self.assertIn("CLOUD KILLSWITCH OFF", reason_codex)
            self.assertEqual(fetch_count, 1)

        # Force TTL expiry and simulate offline network -> falls back to cached remote state
        os.environ["INTEGRITY_CLOUD_TTL"] = "0"

        def fetcher_offline(url: str, key: str, timeout: float) -> dict:
            raise urllib.error.URLError("network down")

        # Default (fail-safe offline): still enforces last cached disabled_vendors for codex
        allowed_off_codex, _ = core.is_allowed(
            action="ssh",
            state_file=self.state,
            cloud_fetcher=fetcher_offline,
        )
        self.assertFalse(allowed_off_codex)

        # Default (fail-safe offline): claude + ssh allowed using local + cached state
        self.as_actor("claude")
        allowed_off_claude, _ = core.is_allowed(
            action="ssh",
            state_file=self.state,
            cloud_fetcher=fetcher_offline,
        )
        self.assertTrue(allowed_off_claude)

        # With --cloud-fail-closed: offline cloud REFUSES claude + ssh!
        allowed_fc, reason_fc = core.is_allowed(
            action="ssh",
            state_file=self.state,
            cloud_fail_closed=True,
            cloud_fetcher=fetcher_offline,
        )
        self.assertFalse(allowed_fc)
        self.assertIn("CLOUD UNREACHABLE", reason_fc)

    def test_cloud_sync_requires_license_key_and_valid_url(self) -> None:
        rc, _, err = self._run_cli(["cloud-sync"])
        self.assertEqual(rc, 2)
        self.assertIn("license key", err.lower())

        rc2, _, err2 = self._run_cli(
            ["cloud-sync", "--cloud-url", "file:///etc/passwd", "--license-key", "IHA-x"]
        )
        self.assertEqual(rc2, 2)
        self.assertIn("https://", err2)

    def test_default_cloud_fetcher_headers_and_timeout(self) -> None:
        captured: dict[str, object] = {}

        class _FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self) -> bytes:
                return json.dumps({"ok": True, "state": {"master_panic": False}}).encode("utf-8")

        def fake_urlopen(req, timeout=None):
            captured["url"] = req.full_url
            captured["auth"] = req.get_header("Authorization")
            captured["ua"] = req.get_header("User-agent")
            captured["timeout"] = timeout
            return _FakeResp()

        with mock.patch.object(cloud.urllib.request, "urlopen", side_effect=fake_urlopen):
            res = cloud.default_cloud_fetcher("https://integrity.subnet.zp.ua/", "IHA-abc")
        self.assertTrue(res["ok"])
        self.assertEqual(captured["url"], "https://integrity.subnet.zp.ua/api/v1/killswitch/state")
        self.assertEqual(captured["auth"], "Bearer IHA-abc")
        self.assertEqual(captured["ua"], "integrity-harness-cli/1.2")
        self.assertEqual(captured["timeout"], 3.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
