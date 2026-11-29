"""Unit tests for 1-command hook auto-installer (`install-hooks` / `uninstall-hooks`)."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from agent_killswitch import ancestry, core, hooks


class HookInstallerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.state = Path(self.tmp.name) / "state.json"
        self.log = Path(self.tmp.name) / "audit.jsonl"
        self._saved_env = {
            k: os.environ.get(k)
            for k in ("AGENT_KILLSWITCH_STATE", "AGENT_KILLSWITCH_LOG", "HOME")
        }
        os.environ["AGENT_KILLSWITCH_STATE"] = str(self.state)
        os.environ["AGENT_KILLSWITCH_LOG"] = str(self.log)
        os.environ["HOME"] = str(self.home)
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

    def test_install_all_fresh_dry_run_and_apply_idempotent(self) -> None:
        self.as_actor("owner")
        # Dry-run creates zero files
        rc, out, _ = self._run_cli(["install-hooks", "--all", "--home", str(self.home), "--dry-run", "--json"])
        self.assertEqual(rc, 0)
        payload = json.loads(out)
        self.assertTrue(payload["dry_run"])
        self.assertEqual(len(payload["results"]), 4)
        for item in payload["results"]:
            self.assertEqual(item["status"], "would_install")
            self.assertFalse(Path(item["path"]).exists())

        # Real install across all 4 clients
        rc, out, _ = self._run_cli(["install-hooks", "--all", "--home", str(self.home), "--json"])
        self.assertEqual(rc, 0)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertEqual({r["target"] for r in payload["results"]}, {"claude", "codex", "cursor", "antigravity"})
        for item in payload["results"]:
            self.assertEqual(item["status"], "installed")
            self.assertIsNone(item["backup"])
            self.assertTrue(Path(item["path"]).is_file())

        # Verify Cursor has both beforeShellExecution and PreToolUse
        cursor_cfg = json.loads((self.home / ".cursor" / "hooks.json").read_text(encoding="utf-8"))
        self.assertEqual(cursor_cfg["version"], 1)
        self.assertEqual(cursor_cfg["hooks"]["beforeShellExecution"][0]["command"], "agent-killswitch check")
        self.assertEqual(cursor_cfg["hooks"]["PreToolUse"][0]["hooks"][0]["command"], "agent-killswitch check")

        # Verify Claude, Antigravity, Codex paths
        for rel in (".claude/settings.json", ".gemini/settings.json", ".codex/hooks.json"):
            cfg = json.loads((self.home / rel).read_text(encoding="utf-8"))
            self.assertEqual(cfg["hooks"]["PreToolUse"][0]["hooks"][0]["command"], "agent-killswitch check")

        # Second run is strictly idempotent: unchanged and NO .bak created
        rc2, out2, _ = self._run_cli(["install-hooks", "--all", "--home", str(self.home), "--json"])
        self.assertEqual(rc2, 0)
        payload2 = json.loads(out2)
        for item in payload2["results"]:
            self.assertEqual(item["status"], "unchanged")
            self.assertFalse(item["changed"])
            self.assertIsNone(item["backup"])
        self.assertEqual(list(self.home.rglob("*.bak")), [])

    def test_preserves_unrelated_settings_and_hooks_with_backup_and_clean_uninstall(self) -> None:
        self.as_actor("owner")
        claude_path = self.home / ".claude" / "settings.json"
        claude_path.parent.mkdir(parents=True, exist_ok=True)
        existing = {
            "theme": "dark",
            "permissions": {"allow": ["Read"]},
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [{"type": "command", "command": "my-custom-linter --check"}],
                    }
                ],
                "PostToolUse": [
                    {"matcher": "*", "hooks": [{"type": "command", "command": "echo done"}]}
                ],
            },
        }
        claude_path.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")

        custom_state = self.tmp.name + "/hardened state.json"
        rc, out, _ = self._run_cli(
            ["install-hooks", "--claude", "--state", custom_state, "--home", str(self.home), "--json"]
        )
        self.assertEqual(rc, 0)
        res = json.loads(out)["results"][0]
        self.assertEqual(res["status"], "installed")
        self.assertIsNotNone(res["backup"])
        backup_path = Path(res["backup"])
        self.assertTrue(backup_path.is_file())
        self.assertEqual(json.loads(backup_path.read_text(encoding="utf-8")), existing)

        patched = json.loads(claude_path.read_text(encoding="utf-8"))
        self.assertEqual(patched["theme"], "dark")
        self.assertEqual(patched["permissions"], {"allow": ["Read"]})
        self.assertEqual(len(patched["hooks"]["PostToolUse"]), 1)
        self.assertEqual(len(patched["hooks"]["PreToolUse"]), 2)
        self.assertIn(f'--state "{custom_state}" check', patched["hooks"]["PreToolUse"][1]["hooks"][0]["command"])

        # Updating --state updates in place rather than duplicating
        rc_upd, out_upd, _ = self._run_cli(
            [
                "install-hooks",
                "--claude",
                "--state",
                "/etc/agent-killswitch/state.json",
                "--home",
                str(self.home),
                "--json",
            ]
        )
        self.assertEqual(rc_upd, 0)
        self.assertEqual(json.loads(out_upd)["results"][0]["status"], "updated")
        patched2 = json.loads(claude_path.read_text(encoding="utf-8"))
        self.assertEqual(len(patched2["hooks"]["PreToolUse"]), 2)

        # LLM caller is REFUSED on uninstall-hooks
        self.as_actor("claude")
        rc_denied, _, err_denied = self._run_cli(["uninstall-hooks", "--claude", "--home", str(self.home)])
        self.assertEqual(rc_denied, core.EXIT_REFUSED)
        self.assertIn("REFUSED", err_denied)
        self.assertEqual(len(json.loads(claude_path.read_text(encoding="utf-8"))["hooks"]["PreToolUse"]), 2)

        # Owner uninstall cleanly removes only killswitch hook and preserves all unrelated data
        self.as_actor("owner")
        rc_un, out_un, _ = self._run_cli(["uninstall-hooks", "--claude", "--home", str(self.home), "--json"])
        self.assertEqual(rc_un, 0)
        un_res = json.loads(out_un)["results"][0]
        self.assertEqual(un_res["status"], "uninstalled")
        self.assertIsNotNone(un_res["backup"])
        restored = json.loads(claude_path.read_text(encoding="utf-8"))
        self.assertEqual(restored, existing)

    def test_cursor_clean_uninstall_preserves_custom_hooks(self) -> None:
        self.as_actor("owner")
        cursor_path = self.home / ".cursor" / "hooks.json"
        cursor_path.parent.mkdir(parents=True, exist_ok=True)
        existing = {
            "version": 1,
            "hooks": {
                "beforeShellExecution": [{"command": "custom-audit-hook"}],
            },
        }
        cursor_path.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")

        rc, _, _ = self._run_cli(["install-hooks", "--cursor", "--home", str(self.home)])
        self.assertEqual(rc, 0)
        installed = json.loads(cursor_path.read_text(encoding="utf-8"))
        self.assertEqual(len(installed["hooks"]["beforeShellExecution"]), 2)
        self.assertIn("PreToolUse", installed["hooks"])

        # Uninstall via --uninstall alias on install-hooks
        rc_u, _, _ = self._run_cli(["install-hooks", "--cursor", "--uninstall", "--home", str(self.home)])
        self.assertEqual(rc_u, 0)
        after = json.loads(cursor_path.read_text(encoding="utf-8"))
        self.assertEqual(after, existing)

    def test_corrupt_json_refused_without_clobbering_and_env_home_honored(self) -> None:
        self.as_actor("owner")
        codex_path = self.home / ".codex" / "hooks.json"
        codex_path.parent.mkdir(parents=True, exist_ok=True)
        codex_path.write_text("{not valid json", encoding="utf-8")

        # Omit --home to verify HOME env var is honored cross-platform
        rc, out, _ = self._run_cli(["install-hooks", "--codex", "--json"])
        self.assertEqual(rc, 1)
        res = json.loads(out)["results"][0]
        self.assertEqual(res["status"], "error")
        self.assertEqual(codex_path.read_text(encoding="utf-8"), "{not valid json")

    def test_requires_at_least_one_target_flag_and_rejects_bad_state(self) -> None:
        self.as_actor("owner")
        rc, _, err = self._run_cli(["install-hooks", "--home", str(self.home)])
        self.assertEqual(rc, 2)
        self.assertIn("--all", err)

        with self.assertRaises(ValueError):
            hooks.build_hook_command(state_override='bad"quote')


if __name__ == "__main__":
    unittest.main(verbosity=2)
