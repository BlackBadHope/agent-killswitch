"""Comprehensive unit tests for agent-killswitch (Windows, Linux, macOS, Web UI, Agensi gate)."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from agent_killswitch import ancestry, core, web

REPO_ROOT = Path(__file__).resolve().parent.parent
AGENSI_SCRIPT = REPO_ROOT / "agensi-skill" / "scripts" / "killswitch_gate.py"


class BaseTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.state = self.dir / "state.json"
        self.log = self.dir / "audit.jsonl"
        self._saved_env = {
            k: os.environ.get(k)
            for k in ("AGENT_KILLSWITCH_STATE", "AGENT_KILLSWITCH_LOG", "LLM_VENDOR")
        }
        os.environ["AGENT_KILLSWITCH_STATE"] = str(self.state)
        os.environ["AGENT_KILLSWITCH_LOG"] = str(self.log)
        os.environ.pop("LLM_VENDOR", None)
        self._orig_detect = ancestry.detect_vendor
        self._orig_web_actor = ancestry.web_actor

    def tearDown(self) -> None:
        ancestry.detect_vendor = self._orig_detect
        ancestry.web_actor = self._orig_web_actor
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def as_actor(self, actor: str) -> None:
        ancestry.detect_vendor = lambda *a, **k: actor

    def read_state(self) -> dict:
        return json.loads(self.state.read_text(encoding="utf-8"))


class WindowsAncestryTests(BaseTestCase):
    CASES = (
        (["python.exe", "bash.exe", "ssh.exe", "claude.exe", "explorer.exe"], {}, "claude"),
        (["python.exe", "language_server_windows_x64.exe", "antigravity.exe"], {}, "antigravity"),
        (["python.exe", "cmd.exe", "codex.exe"], {"LLM_VENDOR": "cursor"}, "codex"),
        (["python.exe", "cursor.exe", "explorer.exe"], {}, "cursor"),
        (["python.exe", "bash.exe"], {}, "unknown_llm"),
        (["python.exe"], {}, "unknown_llm"),
        ([], {}, "unknown_llm"),
        (["python.exe", "node.exe", "explorer.exe"], {}, "unknown_llm"),
        (["python.exe", "node.exe"], {"LLM_VENDOR": "owner"}, "unknown_llm"),
        (["python.exe", "cmd.exe", "ssh.exe", "pwsh.exe", "windowsterminal.exe", "explorer.exe"], {}, "owner"),
        (["python.exe", "pwsh.exe", "windowsterminal.exe", "svchost.exe", "services.exe", "wininit.exe"], {}, "owner"),
        # Orphaned shells without a live session anchor must fail closed.
        (["python.exe", "pwsh.exe"], {}, "unknown_llm"),
        (["python.exe", "cmd.exe"], {}, "unknown_llm"),
        (["python.exe", "powershell.exe", "conhost.exe", "pwsh.exe"], {}, "unknown_llm"),
        (["python.exe", "pwsh.exe", "explorer.exe"], {}, "owner"),
        (["python.exe", "powershell.exe", "svchost.exe", "services.exe", "wininit.exe"], {}, "service"),
        (["python.exe", "bash.exe", "ssh.exe", "pythonw.exe"], {}, "service"),
        (["python.exe", "bash.exe"], {"CLAUDECODE": "1"}, "claude"),
        (["python.exe", "sh.exe", "ssh.exe"], {"AI_AGENT": "claude-code_2_agent"}, "claude"),
        (["python.exe", "bash.exe"], {"CLAUDECODE": "0"}, "unknown_llm"),
        (["python.exe", "pwsh.exe", "windowsterminal.exe", "explorer.exe"], {"CLAUDECODE": "1"}, "claude"),
        ([], {"CLAUDECODE": "1"}, "unknown_llm"),
    )

    def test_windows_classification(self) -> None:
        for names, env, expected in self.CASES:
            with self.subTest(names=names, env=env):
                self.assertEqual(ancestry.detect_vendor(names, env=env), expected)

    def test_msys_table_parsing(self) -> None:
        sample = (
            "      PID    PPID    PGID     WINPID   TTY         UID    STIME COMMAND\n"
            "   242585  242584  242581      46052  ?         197609 21:46:17 /c/Python312/python\n"
            "S  242581       1  242581      35500  ?         197609 21:46:17 /usr/bin/bash\n"
            "   242584  242581  242581      12868  ?         197609 21:46:17 /usr/bin/ssh\n"
            "garbage line\n"
        )
        self.assertEqual(ancestry._parse_msys_ps(sample), {46052: 12868, 12868: 35500})


class PosixAndMacOSAncestryTests(BaseTestCase):
    def test_linux_classifier(self) -> None:
        owner_chain = [
            ("python", "/usr/bin/agent-killswitch"),
            ("bash", "/bin/bash"),
            ("gnome-terminal-server", "/usr/libexec/gnome-terminal-server"),
            ("systemd", "/sbin/init"),
        ]
        self.assertEqual(ancestry.classify_linux(owner_chain, {}), "owner")

        claude_chain = [
            ("python", "killswitch.py"),
            ("bash", "/bin/bash"),
            ("node", "/usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js"),
            ("systemd", "/sbin/init"),
        ]
        self.assertEqual(ancestry.classify_linux(claude_chain, {}), "claude")

        detached_shell = [("python", "killswitch.py"), ("bash", "/bin/bash"), ("systemd", "/sbin/init")]
        self.assertEqual(ancestry.classify_linux(detached_shell, {}), "unknown_llm")
        self.assertEqual(ancestry.classify_linux(detached_shell, {"CLAUDECODE": "1"}), "claude")

        # Non-interactive SSH (no SSH_TTY / no TTY) must stay fail-closed.
        ssh_session = [("python", "killswitch.py"), ("bash", "/bin/bash"), ("sshd", "/usr/sbin/sshd"), ("systemd", "")]
        self.assertEqual(ancestry.classify_linux(ssh_session, {}, is_tty=False), "unknown_llm")
        self.assertEqual(ancestry.classify_linux(ssh_session, {"SSH_TTY": "/dev/pts/0"}, is_tty=False), "unknown_llm")
        self.assertEqual(ancestry.classify_linux(ssh_session, {}, is_tty=True), "unknown_llm")

        # Interactive human SSH (OpenSSH 9.8+ sshd-session or sshd + SSH_TTY + TTY) -> owner.
        ssh_interactive = [
            ("python", "killswitch.py"),
            ("bash", "/bin/bash"),
            ("sshd-session", "/usr/lib/openssh/sshd-session"),
            ("sshd", "/usr/sbin/sshd"),
            ("systemd", "/sbin/init"),
        ]
        self.assertEqual(ancestry.classify_linux(ssh_interactive, {"SSH_TTY": "/dev/pts/1"}, is_tty=True), "owner")
        self.assertEqual(ancestry.classify_linux(ssh_session, {"SSH_TTY": "/dev/pts/0"}, is_tty=True), "owner")
        # LLM inside interactive SSH still classifies as LLM, never owner.
        self.assertEqual(
            ancestry.classify_linux(ssh_interactive, {"SSH_TTY": "/dev/pts/1", "CLAUDECODE": "1"}, is_tty=True),
            "claude",
        )
        # Spoofed SSH_TTY on detached shell without sshd ancestry stays fail-closed.
        self.assertEqual(
            ancestry.classify_linux(detached_shell, {"SSH_TTY": "/dev/pts/1"}, is_tty=True),
            "unknown_llm",
        )

    def test_macos_ps_parsing_and_walk(self) -> None:
        ps_out = (
            "    1     0 /sbin/launchd\n"
            "  501     1 /Applications/iTerm.app/Contents/MacOS/iTerm2\n"
            "  610   501 /usr/bin/login\n"
            "  611   610 -zsh\n"
            "  900   611 /opt/homebrew/bin/python3.12\n"
            "  950   611 /Applications/Claude.app/Contents/MacOS/Claude\n"
            "  951   950 /bin/zsh\n"
            "  952   951 /opt/homebrew/bin/python3.12\n"
        )
        table = ancestry._parse_macos_ps(ps_out)
        self.assertEqual(table[611], (610, "-zsh"))

        args_map = {
            900: ["python3.12", "killswitch.py", "status"],
            952: ["python3.12", "killswitch.py", "resume"],
        }
        owner_entries = ancestry.read_macos_ancestry(
            start_pid=900, ps_table=table, args_loader=lambda p: args_map.get(p, [])
        )
        self.assertIsNotNone(owner_entries)
        self.assertEqual(ancestry.classify_macos(owner_entries, {}), "owner")

        claude_entries = ancestry.read_macos_ancestry(
            start_pid=952, ps_table=table, args_loader=lambda p: args_map.get(p, [])
        )
        self.assertIsNotNone(claude_entries)
        self.assertEqual(ancestry.classify_macos(claude_entries, {}), "claude")

    def test_lsof_peer_parser(self) -> None:
        lsof_out = (
            "p4412\n"
            "n127.0.0.1:53210->127.0.0.1:8787\n"
            "p9901\n"
            "n127.0.0.1:8787->127.0.0.1:53210\n"
        )
        self.assertEqual(ancestry._parse_lsof_peer(lsof_out, 53210, 8787), 4412)
        self.assertEqual(ancestry._parse_lsof_peer(lsof_out, 11111, 8787), 0)

    def test_live_ancestry_nonempty_on_supported_os(self) -> None:
        if ancestry.ANCESTRY_SUPPORTED:
            names = ancestry.get_process_ancestor_names()
            self.assertGreater(len(names), 0)


class PolicyAndAdminTests(BaseTestCase):
    def ns(self, **kw) -> argparse.Namespace:
        defaults = {"state": None, "reason": None}
        defaults.update(kw)
        return argparse.Namespace(**defaults)

    def test_evaluation_matrix(self) -> None:
        self.as_actor("owner")
        core.load_state(self.state, allow_init=True)

        def ok(vendor: str, action: str = "ssh") -> bool:
            return core.is_allowed(vendor=vendor, action=action, state_file=self.state)[0]

        self.assertTrue(ok("claude"))
        self.assertTrue(ok("cline"))
        self.assertTrue(ok("service"))
        self.assertFalse(ok("unknown_llm"))
        self.assertFalse(ok("unregistered-vendor"))
        self.assertTrue(set(ancestry.KNOWN_VENDORS).issubset(core.DEFAULT_VENDORS))

        state = core.load_state(self.state)
        state["vendors"]["claude"]["enabled"] = False
        core.save_state(self.state, state, "test")
        self.assertFalse(ok("claude"))
        self.assertTrue(ok("codex"))

        state["vendors"]["claude"]["enabled"] = True
        state["scopes"]["secrets"] = False
        core.save_state(self.state, state, "test")
        self.assertFalse(ok("claude", "secrets"))
        self.assertTrue(ok("claude", "ssh"))

        state["master_panic"] = True
        core.save_state(self.state, state, "test")
        self.assertFalse(ok("codex"))
        self.assertFalse(ok("service"))
        self.assertTrue(ok("owner"))

    def test_corrupt_state_fails_closed(self) -> None:
        self.as_actor("owner")
        self.state.write_text("{corrupt json", encoding="utf-8")
        self.assertFalse(core.is_allowed(vendor="claude", state_file=self.state)[0])
        self.assertTrue(core.is_allowed(vendor="owner", state_file=self.state)[0])

    def test_utf8_bom_state_json_loads_cleanly(self) -> None:
        self.as_actor("claude")
        state = core.init_state()
        self.state.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8-sig")
        self.assertTrue(self.state.read_bytes().startswith(b"\xef\xbb\xbf"))
        allowed, _ = core.is_allowed(state_file=self.state)
        self.assertTrue(allowed)

    def test_llm_can_tighten_but_never_restore(self) -> None:
        self.as_actor("claude")
        self.assertEqual(core.cmd_set_vendor(self.ns(vendor="cursor"), False), 0)
        self.assertFalse(self.read_state()["vendors"]["cursor"]["enabled"])
        self.assertEqual(core.cmd_set_vendor(self.ns(vendor="cursor"), True), core.EXIT_REFUSED)
        self.assertFalse(self.read_state()["vendors"]["cursor"]["enabled"])

        self.assertEqual(core.cmd_set_scope(self.ns(scope="deploy"), False), 0)
        self.assertFalse(self.read_state()["scopes"]["deploy"])
        self.assertEqual(core.cmd_set_scope(self.ns(scope="deploy"), True), core.EXIT_REFUSED)

        self.assertEqual(core.cmd_panic(self.ns()), 0)
        self.assertEqual(core.cmd_resume(self.ns()), core.EXIT_REFUSED)
        self.assertTrue(self.read_state()["master_panic"])

    def test_owner_can_restore(self) -> None:
        self.as_actor("claude")
        core.cmd_set_vendor(self.ns(vendor="cursor"), False)
        core.cmd_panic(self.ns())

        self.as_actor("owner")
        self.assertEqual(core.cmd_resume(self.ns()), 0)
        self.assertEqual(core.cmd_set_vendor(self.ns(vendor="cursor"), True), 0)
        state = self.read_state()
        self.assertFalse(state["master_panic"])
        self.assertTrue(state["vendors"]["cursor"]["enabled"])

    def test_vendor_name_validation_and_spoofing_blocked(self) -> None:
        self.as_actor("owner")
        core.load_state(self.state, allow_init=True)
        self.assertEqual(core.cmd_set_vendor(self.ns(vendor="x; rm -rf /"), False), 2)

        # Disable claude & antigravity while leaving codex enabled
        self.assertEqual(core.cmd_set_vendor(self.ns(vendor="claude"), False), 0)
        self.assertEqual(core.cmd_set_vendor(self.ns(vendor="antigravity"), False), 0)

        # [P1-6] Detected claude CANNOT pass --vendor codex to bypass its own killswitch!
        self.as_actor("claude")
        self.assertEqual(core.main(["check", "--vendor", "codex"]), core.EXIT_REFUSED)
        self.assertEqual(core.main(["check", "--vendor", "owner"]), core.EXIT_REFUSED)

        # Detected antigravity CANNOT pass vendor="codex" in Python API either!
        self.as_actor("antigravity")
        allowed_agy, reason_agy = core.is_allowed(vendor="codex", state_file=self.state)
        self.assertFalse(allowed_agy)
        self.assertIn("antigravity", reason_agy)

        # unknown_llm CANNOT spoof owner!
        self.as_actor("unknown_llm")
        self.assertFalse(core.is_allowed(vendor="owner", state_file=self.state)[0])

        # owner CAN still test a vendor policy explicitly via --vendor
        self.as_actor("owner")
        self.assertEqual(core.main(["check", "--vendor", "claude"]), core.EXIT_REFUSED)
        self.assertEqual(core.main(["check", "--vendor", "codex"]), core.EXIT_ALLOWED)

    def test_cline_detected_caller_allowed_out_of_the_box(self) -> None:
        core.load_state(self.state, allow_init=True)
        self.as_actor("cline")
        allowed, reason = core.is_allowed(action="ssh", state_file=self.state)
        self.assertTrue(allowed, reason)

    def test_missing_state_fails_closed_until_owner_init_or_resume(self) -> None:
        self.assertFalse(self.state.exists())
        self.as_actor("claude")
        # load_state(allow_init=False) fails CLOSED without creating state.json
        st = core.load_state(self.state, allow_init=False)
        self.assertTrue(st["master_panic"])
        self.assertEqual(st["updated_by"], "state-missing")
        self.assertFalse(self.state.exists())

        # check fails CLOSED when state file is missing
        allowed, reason = core.is_allowed(action="ssh", state_file=self.state)
        self.assertFalse(allowed)
        self.assertIn("MASTER PANIC", reason)
        self.assertEqual(core.main(["check"]), core.EXIT_REFUSED)

        # LLM cannot initialize or resume
        self.assertEqual(core.main(["init"]), core.EXIT_REFUSED)
        self.assertEqual(core.main(["resume"]), core.EXIT_REFUSED)
        self.assertFalse(self.state.exists())

        # Owner CAN initialize via `init`, after which claude is allowed
        self.as_actor("owner")
        self.assertEqual(core.main(["init"]), 0)
        self.assertTrue(self.state.exists())
        self.as_actor("claude")
        self.assertTrue(core.is_allowed(action="ssh", state_file=self.state)[0])

        # Deleting state.json again fails CLOSED until owner runs `resume`
        self.state.unlink()
        self.assertFalse(core.is_allowed(action="ssh", state_file=self.state)[0])
        self.as_actor("owner")
        self.assertEqual(core.main(["resume"]), 0)
        self.as_actor("claude")
        self.assertTrue(core.is_allowed(action="ssh", state_file=self.state)[0])

    def test_audit_text_sanitization_strips_controls_and_xss(self) -> None:
        dirty = "alert\r\n<script>evil()</script>\x00\x1b[31m" + ("A" * 500)
        cleaned = core._sanitize_audit_text(dirty, max_len=120)
        self.assertNotIn("\r", cleaned)
        self.assertNotIn("\n", cleaned)
        self.assertNotIn("<", cleaned)
        self.assertNotIn(">", cleaned)
        self.assertNotIn("\x00", cleaned)
        self.assertLessEqual(len(cleaned), 120)

        core.log_audit_event("bad\n<act>", {"reason": dirty, "ancestors": ["a\nb", "<evil>"]}, path=self.log)
        raw_lines = self.log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(raw_lines), 1)
        rec = json.loads(raw_lines[0])
        self.assertNotIn("<", rec["action"])
        self.assertNotIn("\n", rec["action"])
        self.assertNotIn("<", rec["reason"])
        self.assertEqual(rec["ancestors"], ["ab", "evil"])

    def test_state_lock_recovers_stale_lockfile(self) -> None:
        lock_file = self.state.with_name(f"{self.state.name}.lock")
        lock_file.write_text("999999:0.0", encoding="ascii")
        stale_ts = 1_000_000.0
        os.utime(lock_file, (stale_ts, stale_ts))
        with core.state_lock(self.state, timeout=1.0, stale_after=30.0):
            self.assertTrue(lock_file.exists())
        self.assertFalse(lock_file.exists())

    def test_tmp_cleaned_on_replace_failure(self) -> None:
        from unittest import mock

        state = core.init_state()
        with (
            mock.patch.object(core, "_atomic_replace", side_effect=PermissionError("locked")),
            self.assertRaises(PermissionError),
        ):
            core.save_state(self.state, state, actor="test")
        leftover_tmps = list(self.dir.glob("*.tmp"))
        self.assertEqual(leftover_tmps, [])

    def test_16_process_parallel_concurrency_stress(self) -> None:
        # Pre-initialize state file and launch 16 parallel CLI subprocesses simultaneously:
        # 8 disabling distinct vendors (v0..v7) + 8 disabling distinct scopes (s0..s7).
        core.load_state(self.state, create_if_missing=True)
        env = dict(os.environ)
        env["AGENT_KILLSWITCH_STATE"] = str(self.state)
        env["AGENT_KILLSWITCH_LOG"] = str(self.log)
        env["LLM_VENDOR"] = "claude"
        env["PYTHONPATH"] = str(REPO_ROOT)

        cmds: list[list[str]] = []
        for idx in range(8):
            cmds.append([sys.executable, "-m", "agent_killswitch", "--state", str(self.state), "off", f"v{idx}"])
            cmds.append([sys.executable, "-m", "agent_killswitch", "--state", str(self.state), "scope-off", f"s{idx}"])

        procs = [
            subprocess.Popen(
                cmd,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for cmd in cmds
        ]
        results = [(p.communicate(timeout=30), p.returncode) for p in procs]
        failures = [(idx, rc, err) for idx, ((_out, err), rc) in enumerate(results) if rc != 0]
        self.assertEqual(failures, [], f"Concurrent CLI crashes detected: {failures}")

        # Zero orphaned .tmp files
        leftover_tmps = list(self.dir.glob("*.tmp"))
        self.assertEqual(leftover_tmps, [], f"Orphaned .tmp files leaked: {leftover_tmps}")

        # 100% of all 16 vendor & scope updates preserved
        final_state = self.read_state()
        for idx in range(8):
            v_key = f"v{idx}"
            s_key = f"s{idx}"
            self.assertIn(v_key, final_state["vendors"], f"Lost vendor update: {v_key}")
            self.assertIs(final_state["vendors"][v_key]["enabled"], False, f"Vendor {v_key} not disabled")
            self.assertIn(s_key, final_state["scopes"], f"Lost scope update: {s_key}")
            self.assertIs(final_state["scopes"][s_key], False, f"Scope {s_key} not disabled")

    def test_check_hook_formats_emit_exit_2_and_exact_vendor_json(self) -> None:
        import io
        from contextlib import redirect_stderr, redirect_stdout

        self.as_actor("claude")
        core.cmd_panic(self.ns(reason="redteam test"))

        # Default --hook-format none preserves EXIT_REFUSED = 3
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc_none = core.main(["check"])
        self.assertEqual(rc_none, core.EXIT_REFUSED)
        self.assertEqual(out.getvalue().strip(), "")

        # Vendor hook formats exit with 2 and emit exact vendor blocking JSON on stdout
        for fmt in ("claude", "codex", "gemini"):
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = core.main(["check", "--hook-format", fmt])
            self.assertEqual(rc, core.EXIT_HOOK_BLOCK)
            data = json.loads(out.getvalue().strip())
            self.assertEqual(data["decision"], "block")
            self.assertIn("MASTER PANIC", data["reason"])

        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc_agy = core.main(["check", "--hook-format", "antigravity"])
        self.assertEqual(rc_agy, core.EXIT_HOOK_BLOCK)
        agy_data = json.loads(out.getvalue().strip())
        self.assertEqual(agy_data["decision"], "deny")
        self.assertIn("MASTER PANIC", agy_data["reason"])

        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc_cur = core.main(["check", "--hook-format", "cursor"])
        self.assertEqual(rc_cur, core.EXIT_HOOK_BLOCK)
        cur_data = json.loads(out.getvalue().strip())
        self.assertIs(cur_data["continue"], False)
        self.assertEqual(cur_data["permission"], "deny")
        self.assertIn("MASTER PANIC", cur_data["userMessage"])


class DashboardTests(BaseTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.server = web.ThreadingHTTPServer(("127.0.0.1", 0), web.KillswitchHTTPHandler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        super().tearDown()

    def post(self, path: str, payload: dict, origin: str | None = None) -> int:
        headers = {"Content-Type": "application/json"}
        if origin:
            headers["Origin"] = origin
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request("POST", path, body=json.dumps(payload).encode("utf-8"), headers=headers)
            resp = conn.getresponse()
            resp.read()
            return resp.status
        finally:
            conn.close()

    def test_restore_is_owner_only_and_cross_origin_refused(self) -> None:
        ancestry.web_actor = lambda names: "claude"
        self.assertEqual(self.post("/api/toggle", {"vendor": "codex", "enabled": False}), 200)
        self.assertEqual(self.post("/api/panic", {}), 200)
        self.assertEqual(self.post("/api/toggle", {"vendor": "codex", "enabled": True}), 403)
        self.assertEqual(self.post("/api/resume", {}), 403)

        ancestry.web_actor = lambda names: "owner"
        self.assertEqual(self.post("/api/panic", {}, origin="http://evil.example"), 403)
        self.assertEqual(self.post("/api/resume", {}, origin=f"http://127.0.0.1:{self.port}"), 200)
        self.assertEqual(self.post("/api/toggle", {"vendor": "codex", "enabled": True}), 200)
        state = self.read_state()
        self.assertFalse(state["master_panic"])
        self.assertTrue(state["vendors"]["codex"]["enabled"])

    def test_web_actor_classification(self) -> None:
        ancestry.web_actor = self._orig_web_actor
        self.assertEqual(ancestry.web_actor(["chrome.exe", "explorer.exe"]), "owner")
        self.assertEqual(ancestry.web_actor(["safari", "launchd"]), "owner")
        self.assertEqual(ancestry.web_actor(["chrome.exe", "claude.exe"]), "claude")
        self.assertEqual(ancestry.web_actor(["curl", "bash"]), "unknown_llm")
        self.assertEqual(ancestry.web_actor([]), "unknown_llm")

    def test_live_tcp_peer_pid(self) -> None:
        if not ancestry.ANCESTRY_SUPPORTED:
            self.skipTest("Unsupported OS")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            with socket.create_connection(listener.getsockname()) as client:
                conn, _ = listener.accept()
                with conn:
                    pid = ancestry.tcp_peer_pid(client.getsockname()[1], listener.getsockname()[1])
        self.assertEqual(pid, os.getpid())


class AgensiStandaloneGateTests(BaseTestCase):
    def test_agensi_script_size_and_cli_behavior(self) -> None:
        self.assertTrue(AGENSI_SCRIPT.is_file())
        self.assertLess(AGENSI_SCRIPT.stat().st_size, 20_000, "Agensi script must stay under 20 KB")

        env = dict(os.environ)
        env["AGENT_KILLSWITCH_STATE"] = str(self.state)
        env["AGENT_KILLSWITCH_LOG"] = str(self.log)
        env["LLM_VENDOR"] = "claude"

        res = subprocess.run(
            [sys.executable, str(AGENSI_SCRIPT), "panic", "--reason", "unit test"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

        res_resume = subprocess.run(
            [sys.executable, str(AGENSI_SCRIPT), "resume"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(res_resume.returncode, 3)

        res_check = subprocess.run(
            [sys.executable, str(AGENSI_SCRIPT), "check", "--action", "deploy"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(res_check.returncode, 3)

        res_hook = subprocess.run(
            [sys.executable, str(AGENSI_SCRIPT), "check", "--hook-format", "cursor"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(res_hook.returncode, 2)
        hook_payload = json.loads(res_hook.stdout.strip())
        self.assertIs(hook_payload["continue"], False)
        self.assertEqual(hook_payload["permission"], "deny")

    def test_agensi_ssh_interactive_vs_noninteractive(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("killswitch_gate_mod", AGENSI_SCRIPT)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        ssh_chain = ["python", "bash", "sshd-session", "sshd", "systemd"]
        self.assertEqual(mod.detect_caller(ancestors=ssh_chain, env={}, is_tty=False)[0], "unknown_llm")
        self.assertEqual(
            mod.detect_caller(ancestors=ssh_chain, env={"SSH_TTY": "/dev/pts/0"}, is_tty=False)[0],
            "unknown_llm",
        )
        self.assertEqual(
            mod.detect_caller(ancestors=ssh_chain, env={"SSH_TTY": "/dev/pts/0"}, is_tty=True)[0],
            "owner",
        )
        self.assertEqual(
            mod.detect_caller(ancestors=ssh_chain, env={"SSH_TTY": "/dev/pts/0", "CLAUDECODE": "1"}, is_tty=True)[0],
            "claude",
        )
        self.assertEqual(
            mod.detect_caller(ancestors=["python", "bash", "systemd"], env={"SSH_TTY": "/dev/pts/0"}, is_tty=True)[0],
            "unknown_llm",
        )

    def test_agy_binary_detected_as_antigravity_without_false_positives(self) -> None:
        self.assertEqual(
            ancestry.detect_vendor(ancestors=["python", "bash", "/usr/local/bin/agy", "systemd"], env={}),
            "antigravity",
        )
        self.assertEqual(
            ancestry.detect_vendor(ancestors=["python.exe", "powershell.exe", "agy.exe"], env={}),
            "antigravity",
        )
        # Must NOT false-positive on words containing 'agy' like 'strategy'
        self.assertIsNone(ancestry.match_llm_marker("python strategy.py bash", ["python", "bash"]))

    def test_agensi_status_json_is_zero_write(self) -> None:
        fresh_state = self.state.with_name("fresh_zero_write_state.json")
        self.assertFalse(fresh_state.exists())
        res = subprocess.run(
            [sys.executable, str(AGENSI_SCRIPT), "--state", str(fresh_state), "status", "--json"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        payload = json.loads(res.stdout)
        self.assertFalse(payload["master_panic"])
        self.assertFalse(fresh_state.exists(), "status --json must remain strictly zero-write")

    def test_subcommand_state_flag_supported_across_commands(self) -> None:
        sub_state = self.state.with_name("subcommand_state.json")
        self.assertEqual(core.main(["status", "--state", str(sub_state), "--json"]), 0)
        self.assertFalse(sub_state.exists(), "status --state --json must stay zero-write")
        self.assertEqual(core.main(["panic", "--state", str(sub_state), "--reason", "sub-flag-test"]), 0)
        self.assertTrue(sub_state.is_file())
        self.assertEqual(
            core.main(["check", "--state", str(sub_state), "--hook-format", "claude", "--action", "deploy"]),
            core.EXIT_HOOK_BLOCK,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
