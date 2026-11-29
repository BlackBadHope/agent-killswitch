"""Unit tests for 1-command hook auto-installer (`install-hooks` / `uninstall-hooks`)."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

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

    def test_install_all_5_clients_exact_schemas_and_idempotency(self) -> None:
        self.as_actor("owner")
        missing_hardened = Path(self.tmp.name) / "no-such-hardened-state.json"
        with (
            mock.patch.object(hooks.shutil, "which", return_value="/usr/local/bin/agent-killswitch"),
            mock.patch.object(hooks, "default_hardened_state_file", return_value=missing_hardened),
        ):
            # Dry-run creates zero files
            rc, out, _ = self._run_cli(["install-hooks", "--all", "--home", str(self.home), "--dry-run", "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(out)
            self.assertTrue(payload["dry_run"])
            self.assertEqual(len(payload["results"]), 5)
            for item in payload["results"]:
                self.assertEqual(item["status"], "would_install")
                self.assertFalse(Path(item["path"]).exists())

            # Real install across all 5 clients
            rc, out, _ = self._run_cli(["install-hooks", "--all", "--home", str(self.home), "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertEqual(
                {r["target"] for r in payload["results"]},
                {"claude", "codex", "cursor", "gemini", "antigravity"},
            )
            for item in payload["results"]:
                self.assertEqual(item["status"], "installed")
                self.assertIsNone(item["backup"])
                self.assertTrue(Path(item["path"]).is_file())

            # Claude: ~/.claude/settings.json -> hooks.PreToolUse (matcher ".*")
            claude_cfg = json.loads((self.home / ".claude" / "settings.json").read_text(encoding="utf-8"))
            self.assertEqual(claude_cfg["hooks"]["PreToolUse"][0]["matcher"], ".*")
            self.assertEqual(
                claude_cfg["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
                "agent-killswitch check --hook-format claude",
            )

            # Codex: ~/.codex/hooks.json -> hooks.PreToolUse (matcher ".*")
            codex_cfg = json.loads((self.home / ".codex" / "hooks.json").read_text(encoding="utf-8"))
            self.assertEqual(codex_cfg["hooks"]["PreToolUse"][0]["matcher"], ".*")
            self.assertEqual(
                codex_cfg["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
                "agent-killswitch check --hook-format codex",
            )

            # Gemini CLI: ~/.gemini/settings.json -> hooks.BeforeTool (matcher ".*")
            gemini_cfg = json.loads((self.home / ".gemini" / "settings.json").read_text(encoding="utf-8"))
            self.assertEqual(gemini_cfg["hooks"]["BeforeTool"][0]["matcher"], ".*")
            self.assertEqual(
                gemini_cfg["hooks"]["BeforeTool"][0]["hooks"][0]["command"],
                "agent-killswitch check --hook-format gemini",
            )

            # Antigravity: ~/.gemini/config/hooks.json -> top-level "agent-killswitch": {"PreToolUse": [...]}
            agy_cfg = json.loads((self.home / ".gemini" / "config" / "hooks.json").read_text(encoding="utf-8"))
            self.assertIn("agent-killswitch", agy_cfg)
            self.assertEqual(agy_cfg["agent-killswitch"]["PreToolUse"][0]["matcher"], ".*")
            self.assertEqual(
                agy_cfg["agent-killswitch"]["PreToolUse"][0]["hooks"][0]["command"],
                "agent-killswitch check --hook-format antigravity",
            )

            # Cursor: ~/.cursor/hooks.json -> camelCase preToolUse, beforeShellExecution, beforeMCPExecution
            cursor_cfg = json.loads((self.home / ".cursor" / "hooks.json").read_text(encoding="utf-8"))
            self.assertEqual(cursor_cfg["version"], 1)
            self.assertNotIn("PreToolUse", cursor_cfg["hooks"])
            self.assertEqual(
                cursor_cfg["hooks"]["preToolUse"][0],
                {
                    "matcher": ".*",
                    "command": "agent-killswitch check --hook-format cursor",
                    "failClosed": True,
                },
            )
            self.assertEqual(
                cursor_cfg["hooks"]["beforeShellExecution"][0],
                {
                    "command": "agent-killswitch check --hook-format cursor",
                    "failClosed": True,
                },
            )
            self.assertEqual(
                cursor_cfg["hooks"]["beforeMCPExecution"][0],
                {
                    "command": "agent-killswitch check --hook-format cursor",
                    "failClosed": True,
                },
            )

            # Second run is strictly idempotent: unchanged and NO .bak created
            rc2, out2, _ = self._run_cli(["install-hooks", "--all", "--home", str(self.home), "--json"])
            self.assertEqual(rc2, 0)
            payload2 = json.loads(out2)
            for item in payload2["results"]:
                self.assertEqual(item["status"], "unchanged")
                self.assertFalse(item["changed"])
                self.assertIsNone(item["backup"])
            self.assertEqual(list(self.home.rglob("*.bak")), [])

    def test_dynamic_executable_fallback_and_auto_hardened_state(self) -> None:
        hardened = Path(self.tmp.name) / "hardened_state.json"
        hardened.write_text("{}", encoding="utf-8")

        # When agent-killswitch is NOT on PATH, uses sys.executable -m agent_killswitch
        with (
            mock.patch.object(hooks.shutil, "which", return_value=None),
            mock.patch.object(hooks, "default_hardened_state_file", return_value=hardened),
        ):
            cmd = hooks.build_hook_command("claude")
            self.assertTrue(cmd.startswith(f'"{sys.executable}" -m agent_killswitch'))
            self.assertIn(f'--state "{hardened}"', cmd)
            self.assertIn("check --hook-format claude", cmd)
            self.assertTrue(hooks.is_killswitch_command(cmd))

        # When agent-killswitch IS on PATH and hardened does not exist
        missing = Path(self.tmp.name) / "absent.json"
        with (
            mock.patch.object(hooks.shutil, "which", return_value="/usr/bin/agent-killswitch"),
            mock.patch.object(hooks, "default_hardened_state_file", return_value=missing),
        ):
            cmd2 = hooks.build_hook_command("gemini", "/etc/agent-killswitch/state.json")
            self.assertEqual(
                cmd2,
                'agent-killswitch --state "/etc/agent-killswitch/state.json" check --hook-format gemini',
            )

    def test_utf8_bom_json_files_parsed_cleanly(self) -> None:
        self.as_actor("owner")
        # Write UTF-8 BOM encoded files (common on Windows PowerShell 5.1)
        claude_path = self.home / ".claude" / "settings.json"
        claude_path.parent.mkdir(parents=True, exist_ok=True)
        claude_path.write_text(json.dumps({"theme": "light"}) + "\n", encoding="utf-8-sig")

        agy_path = self.home / ".gemini" / "config" / "hooks.json"
        agy_path.parent.mkdir(parents=True, exist_ok=True)
        agy_path.write_text(
            json.dumps({"other-pack": {"PreToolUse": [{"matcher": ".*", "hooks": []}]}}) + "\n",
            encoding="utf-8-sig",
        )

        # Verify BOM actually written
        self.assertTrue(claude_path.read_bytes().startswith(b"\xef\xbb\xbf"))
        self.assertTrue(agy_path.read_bytes().startswith(b"\xef\xbb\xbf"))

        rc, out, _ = self._run_cli(["install-hooks", "--claude", "--antigravity", "--home", str(self.home), "--json"])
        self.assertEqual(rc, 0)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertEqual(json.loads(claude_path.read_text(encoding="utf-8"))["theme"], "light")
        agy_after = json.loads(agy_path.read_text(encoding="utf-8"))
        self.assertIn("other-pack", agy_after)
        self.assertIn("agent-killswitch", agy_after)

        # Uninstall antigravity preserves other-pack
        rc_un, _, _ = self._run_cli(["uninstall-hooks", "--antigravity", "--home", str(self.home)])
        self.assertEqual(rc_un, 0)
        agy_restored = json.loads(agy_path.read_text(encoding="utf-8"))
        self.assertIn("other-pack", agy_restored)
        self.assertNotIn("agent-killswitch", agy_restored)

    def test_gemini_flag_install_and_clean_uninstall(self) -> None:
        self.as_actor("owner")
        gemini_path = self.home / ".gemini" / "settings.json"
        gemini_path.parent.mkdir(parents=True, exist_ok=True)
        existing = {"selectedAuthType": "oauth", "hooks": {"AfterTool": [{"matcher": ".*", "hooks": []}]}}
        gemini_path.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")

        rc, out, _ = self._run_cli(["install-hooks", "--gemini", "--home", str(self.home), "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["results"][0]["target"], "gemini")
        patched = json.loads(gemini_path.read_text(encoding="utf-8"))
        self.assertIn("BeforeTool", patched["hooks"])
        self.assertIn("AfterTool", patched["hooks"])

        rc_un, _, _ = self._run_cli(["uninstall-hooks", "--gemini", "--home", str(self.home)])
        self.assertEqual(rc_un, 0)
        self.assertEqual(json.loads(gemini_path.read_text(encoding="utf-8")), existing)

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
        self.assertIn(
            f'--state "{custom_state}" check --hook-format claude',
            patched["hooks"]["PreToolUse"][1]["hooks"][0]["command"],
        )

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
        self.assertIn("preToolUse", installed["hooks"])
        self.assertIn("beforeMCPExecution", installed["hooks"])
        self.assertTrue(installed["hooks"]["beforeShellExecution"][1]["failClosed"])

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
