"""Unit and stdio end-to-end tests for the zero-dependency tighten-only MCP server."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from agent_killswitch import __version__, ancestry, core, mcp_server

REPO_ROOT = Path(__file__).resolve().parent.parent


def _parse_tool_payload(response: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    result = response["result"]
    is_error = bool(result.get("isError", False))
    content = result["content"]
    assert isinstance(content, list) and len(content) == 1
    assert content[0]["type"] == "text"
    return json.loads(content[0]["text"]), is_error


class MCPServerUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.state = self.dir / "state.json"
        self.log = self.dir / "audit.jsonl"
        self._saved_env = {
            k: os.environ.get(k)
            for k in (
                "AGENT_KILLSWITCH_STATE",
                "AGENT_KILLSWITCH_LOG",
                "LLM_VENDOR",
                "INTEGRITY_CLOUD_URL",
                "INTEGRITY_LICENSE_KEY",
            )
        }
        os.environ["AGENT_KILLSWITCH_STATE"] = str(self.state)
        os.environ["AGENT_KILLSWITCH_LOG"] = str(self.log)
        os.environ.pop("LLM_VENDOR", None)
        os.environ.pop("INTEGRITY_CLOUD_URL", None)
        os.environ.pop("INTEGRITY_LICENSE_KEY", None)
        self._orig_detect = ancestry.detect_vendor
        self._orig_ancestors = ancestry.get_process_ancestor_names
        ancestry.detect_vendor = lambda *a, **k: "claude"
        ancestry.get_process_ancestor_names = lambda *a, **k: ["python", "claude"]
        self.server = mcp_server.MCPServer()

    def tearDown(self) -> None:
        ancestry.detect_vendor = self._orig_detect
        ancestry.get_process_ancestor_names = self._orig_ancestors
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def _call(self, method: str, params: dict[str, Any] | None = None, req_id: Any = 1) -> dict[str, Any]:
        req: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            req["params"] = params
        resp = self.server.handle_request(req)
        assert resp is not None
        return resp

    def test_initialize_ping_and_notification(self) -> None:
        init_resp = self._call(
            "initialize",
            {"protocolVersion": "2025-03-26", "clientInfo": {"name": "test-client", "version": "1.0"}},
            req_id=1,
        )
        self.assertEqual(init_resp["jsonrpc"], "2.0")
        self.assertEqual(init_resp["id"], 1)
        res = init_resp["result"]
        self.assertEqual(res["protocolVersion"], "2025-03-26")
        self.assertEqual(res["capabilities"], {"tools": {}})
        self.assertEqual(res["serverInfo"], {"name": "agent-killswitch", "version": __version__})

        default_init = self._call("initialize", {}, req_id=2)
        self.assertEqual(default_init["result"]["protocolVersion"], "2024-11-05")

        notif_resp = self.server.handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertIsNone(notif_resp)

        ping_resp = self._call("ping", req_id=3)
        self.assertEqual(ping_resp["result"], {})

    def test_tools_list_is_strictly_tighten_only(self) -> None:
        resp = self._call("tools/list", req_id=10)
        tools = resp["result"]["tools"]
        names = [tool["name"] for tool in tools]
        self.assertEqual(
            names,
            [
                "killswitch_status",
                "killswitch_check",
                "killswitch_panic",
                "killswitch_vendor_off",
                "killswitch_scope_off",
            ],
        )
        forbidden_substrings = ("resume", "restore", "thaw", "uninstall", "_on", "-on", "enable")
        for name in names:
            for bad in forbidden_substrings:
                self.assertNotIn(bad, name.lower())
        self.assertNotIn("on", names)
        self.assertNotIn("resume", names)
        self.assertNotIn("scope-on", names)

    def test_status_is_zero_write_and_reports_state(self) -> None:
        self.assertFalse(self.state.exists())
        resp = self._call("tools/call", {"name": "killswitch_status", "arguments": {}}, req_id=11)
        payload, is_error = _parse_tool_payload(resp)
        self.assertFalse(is_error)
        self.assertFalse(self.state.exists(), "killswitch_status must be zero-write")
        self.assertTrue(payload["master_panic"], "missing state must fail closed")
        self.assertEqual(payload["updated_by"], "state-missing")
        self.assertEqual(payload["disabled_vendors"], [])
        self.assertEqual(payload["disabled_scopes"], [])
        self.assertEqual(payload["state_path"], str(self.state))
        self.assertEqual(payload["caller"], "claude")
        self.assertEqual(payload["ancestors"], ["python", "claude"])

    def test_check_panic_and_block_flow(self) -> None:
        core.load_state(self.state, allow_init=True)
        check_before = self._call(
            "tools/call",
            {"name": "killswitch_check", "arguments": {"vendor": "claude", "action": "deploy"}},
            req_id=20,
        )
        before_data, is_err = _parse_tool_payload(check_before)
        self.assertFalse(is_err)
        self.assertTrue(before_data["allowed"])
        self.assertEqual(before_data["exit_code"], 0)
        self.assertFalse(before_data["master_panic"])

        panic_resp = self._call(
            "tools/call",
            {"name": "killswitch_panic", "arguments": {"reason": "unit test emergency stop"}},
            req_id=21,
        )
        panic_data, is_err = _parse_tool_payload(panic_resp)
        self.assertFalse(is_err)
        self.assertTrue(panic_data["ok"])
        self.assertTrue(panic_data["master_panic"])
        self.assertEqual(panic_data["reason"], "unit test emergency stop")

        check_after = self._call(
            "tools/call",
            {"name": "killswitch_check", "arguments": {"vendor": "claude", "action": "deploy"}},
            req_id=22,
        )
        after_data, is_err = _parse_tool_payload(check_after)
        self.assertFalse(is_err)
        self.assertFalse(after_data["allowed"])
        self.assertEqual(after_data["exit_code"], 3)
        self.assertTrue(after_data["master_panic"])
        self.assertIn("MASTER PANIC", after_data["reason"])

        status_resp = self._call("tools/call", {"name": "killswitch_status", "arguments": {}}, req_id=23)
        status_data, is_err = _parse_tool_payload(status_resp)
        self.assertFalse(is_err)
        self.assertTrue(status_data["master_panic"])

    def test_vendor_off_and_scope_off(self) -> None:
        core.load_state(self.state, allow_init=True)
        scope_resp = self._call(
            "tools/call",
            {"name": "killswitch_scope_off", "arguments": {"scope": "deploy", "reason": "freeze deploys"}},
            req_id=30,
        )
        scope_data, is_err = _parse_tool_payload(scope_resp)
        self.assertFalse(is_err)
        self.assertTrue(scope_data["ok"])
        self.assertEqual(scope_data["scope"], "deploy")
        self.assertFalse(scope_data["enabled"])

        check_deploy = self._call(
            "tools/call",
            {"name": "killswitch_check", "arguments": {"vendor": "claude", "action": "deploy"}},
            req_id=31,
        )
        deploy_data, _ = _parse_tool_payload(check_deploy)
        self.assertFalse(deploy_data["allowed"])
        self.assertEqual(deploy_data["exit_code"], 3)
        self.assertIn("SCOPE DISABLED", deploy_data["reason"])

        check_ssh = self._call(
            "tools/call",
            {"name": "killswitch_check", "arguments": {"vendor": "claude", "action": "ssh"}},
            req_id=32,
        )
        ssh_data, _ = _parse_tool_payload(check_ssh)
        self.assertTrue(ssh_data["allowed"])

        vendor_resp = self._call(
            "tools/call",
            {"name": "killswitch_vendor_off", "arguments": {"vendor": "claude", "reason": "loop detected"}},
            req_id=33,
        )
        vendor_data, is_err = _parse_tool_payload(vendor_resp)
        self.assertFalse(is_err)
        self.assertTrue(vendor_data["ok"])
        self.assertEqual(vendor_data["vendor"], "claude")
        self.assertFalse(vendor_data["enabled"])

        check_claude = self._call(
            "tools/call",
            {"name": "killswitch_check", "arguments": {"vendor": "claude", "action": "ssh"}},
            req_id=34,
        )
        claude_data, _ = _parse_tool_payload(check_claude)
        self.assertFalse(claude_data["allowed"])
        self.assertIn("KILLSWITCH OFF", claude_data["reason"])

        status_resp = self._call("tools/call", {"name": "killswitch_status", "arguments": {}}, req_id=35)
        status_data, _ = _parse_tool_payload(status_resp)
        self.assertIn("claude", status_data["disabled_vendors"])
        self.assertIn("deploy", status_data["disabled_scopes"])

    def test_refuses_restore_and_unknown_tools(self) -> None:
        forbidden = (
            "killswitch_resume",
            "resume",
            "killswitch_on",
            "killswitch_vendor_on",
            "on",
            "killswitch_scope_on",
            "scope-on",
            "net-restore",
            "thaw",
            "uninstall-hooks",
            "unknown_tool_xyz",
        )
        for idx, tool_name in enumerate(forbidden, start=40):
            with self.subTest(tool=tool_name):
                resp = self._call("tools/call", {"name": tool_name, "arguments": {}}, req_id=idx)
                payload, is_err = _parse_tool_payload(resp)
                self.assertTrue(is_err)
                self.assertFalse(payload["ok"])
                self.assertEqual(payload["policy"], "tighten-only")
                self.assertIn("tighten-only", payload["error"])

    def test_validation_and_jsonrpc_errors(self) -> None:
        bad_panic = self._call("tools/call", {"name": "killswitch_panic", "arguments": {"reason": "   "}}, req_id=60)
        _, is_err = _parse_tool_payload(bad_panic)
        self.assertTrue(is_err)

        bad_vendor = self._call(
            "tools/call",
            {"name": "killswitch_vendor_off", "arguments": {"vendor": "owner"}},
            req_id=61,
        )
        _, is_err = _parse_tool_payload(bad_vendor)
        self.assertTrue(is_err)

        parse_err = self.server.handle_line("{not valid json")
        assert parse_err is not None
        self.assertEqual(parse_err["error"]["code"], mcp_server.PARSE_ERROR)

        unknown_method = self._call("resources/list", req_id=62)
        self.assertEqual(unknown_method["error"]["code"], mcp_server.METHOD_NOT_FOUND)

        bad_params = self._call("tools/call", {"arguments": {}}, req_id=63)
        self.assertEqual(bad_params["error"]["code"], mcp_server.INVALID_PARAMS)

    def test_in_memory_stdio_stream(self) -> None:
        init_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05"},
        }
        lines = "\n".join(
            [
                json.dumps(init_req),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                "",
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            ]
        ) + "\n"
        out = io.StringIO()
        rc = mcp_server.serve_stdio(state_override=str(self.state), stdin=io.StringIO(lines), stdout=out)
        self.assertEqual(rc, 0)
        out_lines = [line for line in out.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(out_lines), 2)
        self.assertEqual(json.loads(out_lines[0])["id"], 1)
        self.assertEqual(json.loads(out_lines[1])["id"], 2)


class MCPServerSubprocessTests(unittest.TestCase):
    def _run_session(self, cmd: list[str], state_path: Path, log_path: Path) -> list[dict[str, Any]]:
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "killswitch_check", "arguments": {"vendor": "claude", "action": "deploy"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "killswitch_panic", "arguments": {"reason": "e2e stdio panic"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "killswitch_check", "arguments": {"vendor": "claude", "action": "deploy"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "killswitch_resume", "arguments": {}},
            },
        ]
        stdin_payload = "\n".join(json.dumps(m) for m in messages) + "\n"
        env = os.environ.copy()
        env["AGENT_KILLSWITCH_STATE"] = str(state_path)
        env["AGENT_KILLSWITCH_LOG"] = str(log_path)
        env.pop("INTEGRITY_CLOUD_URL", None)
        env.pop("INTEGRITY_LICENSE_KEY", None)
        proc = subprocess.run(
            cmd,
            input=stdin_payload,
            text=True,
            capture_output=True,
            cwd=str(REPO_ROOT),
            env=env,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stderr: {proc.stderr}")
        self.assertEqual(proc.stderr, "", msg=f"expected empty stderr, got: {proc.stderr!r}")
        out_lines = [line for line in proc.stdout.splitlines() if line.strip()]
        # 8 sent messages minus 1 notification = 7 JSON-RPC responses on stdout
        self.assertEqual(len(out_lines), 7, msg=f"stdout={proc.stdout!r}, stderr={proc.stderr!r}")
        return [json.loads(line) for line in out_lines]

    def test_module_and_cli_stdio_end_to_end(self) -> None:
        entrypoints = (
            [sys.executable, "-m", "agent_killswitch.mcp_server"],
            [sys.executable, str(REPO_ROOT / "killswitch.py"), "mcp-serve"],
        )
        for cmd in entrypoints:
            with self.subTest(cmd=cmd), tempfile.TemporaryDirectory() as tmpdir:
                state_path = Path(tmpdir) / "state.json"
                log_path = Path(tmpdir) / "audit.jsonl"
                core.load_state(state_path, allow_init=True)
                responses = self._run_session(cmd, state_path, log_path)
                by_id = {r["id"]: r for r in responses}

                self.assertEqual(by_id[1]["result"]["serverInfo"]["name"], "agent-killswitch")
                self.assertEqual(by_id[2]["result"], {})
                tool_names = [t["name"] for t in by_id[3]["result"]["tools"]]
                self.assertIn("killswitch_panic", tool_names)
                self.assertNotIn("killswitch_resume", tool_names)

                before_data, before_err = _parse_tool_payload(by_id[4])
                self.assertFalse(before_err)
                self.assertTrue(before_data["allowed"])

                panic_data, panic_err = _parse_tool_payload(by_id[5])
                self.assertFalse(panic_err)
                self.assertTrue(panic_data["master_panic"])

                after_data, after_err = _parse_tool_payload(by_id[6])
                self.assertFalse(after_err)
                self.assertFalse(after_data["allowed"])
                self.assertEqual(after_data["exit_code"], 3)

                resume_data, resume_err = _parse_tool_payload(by_id[7])
                self.assertTrue(resume_err)
                self.assertEqual(resume_data["policy"], "tighten-only")

    def test_registry_manifests_valid(self) -> None:
        server_json_path = REPO_ROOT / "server.json"
        smithery_path = REPO_ROOT / "smithery.yaml"
        self.assertTrue(server_json_path.is_file())
        self.assertTrue(smithery_path.is_file())

        manifest = json.loads(server_json_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["name"], "io.github.BlackBadHope/agent-killswitch")
        self.assertLessEqual(len(manifest["description"]), 100)
        self.assertEqual(manifest["repository"]["url"], "https://github.com/BlackBadHope/agent-killswitch")
        self.assertTrue(isinstance(manifest.get("packages"), list) and len(manifest["packages"]) >= 1)
        pkg = manifest["packages"][0]
        self.assertEqual(pkg["transport"]["type"], "stdio")
        self.assertEqual(pkg["identifier"], "integrity-killswitch")
        meta = manifest["_meta"]["io.github.BlackBadHope/agent-killswitch"]
        self.assertEqual(meta["policy"], "tighten-only")

        smithery_text = smithery_path.read_text(encoding="utf-8")
        self.assertIn("type: stdio", smithery_text)
        self.assertIn("agent_killswitch.mcp_server", smithery_text)


if __name__ == "__main__":
    unittest.main()
