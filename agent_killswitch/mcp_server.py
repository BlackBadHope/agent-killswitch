"""Zero-dependency stdlib JSON-RPC 2.0 stdio MCP server for agent-killswitch.

Security invariant: TIGHTEN-ONLY over MCP.
Exposes read and tighten operations only (status, check, panic, vendor-off, scope-off).
Restore/weakening operations (resume, on, scope-on, net-restore, thaw, uninstall-hooks)
are NEVER exposed and are explicitly refused.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, TextIO

from . import ancestry, core

JSONRPC_VERSION = "2.0"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "agent-killswitch"

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

FORBIDDEN_RESTORE_TOOLS: frozenset[str] = frozenset(
    {
        "resume",
        "killswitch_resume",
        "on",
        "killswitch_on",
        "vendor_on",
        "vendor-on",
        "killswitch_vendor_on",
        "scope_on",
        "scope-on",
        "killswitch_scope_on",
        "net_restore",
        "net-restore",
        "killswitch_net_restore",
        "thaw",
        "killswitch_thaw",
        "uninstall_hooks",
        "uninstall-hooks",
        "killswitch_uninstall_hooks",
        "breakglass",
        "break_glass",
        "break-glass",
        "breakglass_grant",
        "breakglass_on",
        "killswitch_breakglass",
        "killswitch_breakglass_grant",
    }
)

TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "killswitch_status",
        "description": (
            "Read-only status of the local agent-killswitch: master panic flag, disabled vendors, "
            "disabled action scopes, state path, and OS process-ancestry caller classification."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "killswitch_check",
        "description": (
            "Evaluate whether an AI agent vendor and action scope are currently allowed under "
            "local and cached killswitch policy. Returns {allowed, exit_code, reason, ...} without crashing."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "vendor": {
                    "type": "string",
                    "description": (
                        "Optional vendor hint (e.g. claude, codex, cursor, antigravity). "
                        "Cannot override an OS-detected LLM vendor or spoof owner."
                    ),
                },
                "action": {
                    "type": "string",
                    "description": (
                        "Optional action scope to check (e.g. deploy, ssh, secrets, git_push, db_write). "
                        "Defaults to 'any'."
                    ),
                },
                "target": {
                    "type": "string",
                    "description": "Optional target label recorded in audit logs if blocked.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "killswitch_panic",
        "description": (
            "TIGHTEN-ONLY emergency stop: immediately activates Master Panic to block all AI agents. "
            "Cannot be undone via MCP; restore requires the human owner via interactive CLI or Web UI."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "reason": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Required reason explaining why Master Panic is being activated.",
                },
            },
            "required": ["reason"],
            "additionalProperties": False,
        },
    },
    {
        "name": "killswitch_vendor_off",
        "description": (
            "TIGHTEN-ONLY: immediately disables access for a single AI agent vendor "
            "(e.g. claude, codex, cursor, antigravity, gemini). Re-enabling is owner-only outside MCP."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "vendor": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Vendor ID to disable (lowercase alphanumeric, hyphen, underscore).",
                },
                "reason": {
                    "type": "string",
                    "description": "Optional audit reason for disabling this vendor.",
                },
            },
            "required": ["vendor"],
            "additionalProperties": False,
        },
    },
    {
        "name": "killswitch_scope_off",
        "description": (
            "TIGHTEN-ONLY: immediately disables an action scope (e.g. deploy, ssh, secrets, git_push, db_write) "
            "for all AI agents. Re-enabling is owner-only outside MCP."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scope": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Action scope name to disable (e.g. deploy, ssh, secrets, git_push, db_write).",
                },
                "reason": {
                    "type": "string",
                    "description": "Optional audit reason for disabling this scope.",
                },
            },
            "required": ["scope"],
            "additionalProperties": False,
        },
    },
)

ALLOWED_TOOL_NAMES: frozenset[str] = frozenset(tool["name"] for tool in TOOLS)


def _server_version() -> str:
    from . import __version__

    return __version__


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": JSONRPC_VERSION, "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": JSONRPC_VERSION, "id": req_id, "error": err}


def _tool_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
        "isError": is_error,
    }


def _is_restore_attempt(tool_name: str) -> bool:
    norm = tool_name.strip().lower()
    if norm in FORBIDDEN_RESTORE_TOOLS:
        return True
    restore_tokens = (
        "resume", "restore", "thaw", "uninstall", "_on", "-on", "enable",
        "breakglass", "break_glass", "break-glass",
    )
    return any(tok in norm for tok in restore_tokens)


class MCPServer:
    """Stateless JSON-RPC 2.0 MCP server exposing read + tighten-only killswitch tools."""

    def __init__(self, state_override: str | None = None) -> None:
        self.state_override = state_override

    def _tool_status(self, arguments: dict[str, Any]) -> dict[str, Any]:
        if arguments:
            return _tool_result(
                {"ok": False, "error": "killswitch_status does not accept arguments"},
                is_error=True,
            )
        path = core.state_path(self.state_override)
        state = core.load_state(path, allow_init=False)
        caller = ancestry.detect_vendor()
        ancestors = ancestry.get_process_ancestor_names()
        vendors = state.get("vendors", {})
        scopes = state.get("scopes", {})
        disabled_vendors = sorted(
            name for name, info in vendors.items() if not isinstance(info, dict) or not info.get("enabled", True)
        )
        disabled_scopes = sorted(name for name, enabled in scopes.items() if not enabled)
        return _tool_result(
            {
                "master_panic": bool(state.get("master_panic", False)),
                "disabled_vendors": disabled_vendors,
                "disabled_scopes": disabled_scopes,
                "state_path": str(path),
                "updated_at": state.get("updated_at"),
                "updated_by": state.get("updated_by"),
                "note": state.get("note", ""),
                "caller": caller,
                "ancestors": ancestors,
                "vendors": vendors,
                "scopes": scopes,
                "policy": "tighten-only",
            }
        )

    def _tool_check(self, arguments: dict[str, Any]) -> dict[str, Any]:
        vendor_arg = arguments.get("vendor")
        action_arg = arguments.get("action")
        target_arg = arguments.get("target")
        if vendor_arg is not None and not isinstance(vendor_arg, str):
            return _tool_result({"ok": False, "error": "'vendor' must be a string"}, is_error=True)
        if action_arg is not None and not isinstance(action_arg, str):
            return _tool_result({"ok": False, "error": "'action' must be a string"}, is_error=True)
        if target_arg is not None and not isinstance(target_arg, str):
            return _tool_result({"ok": False, "error": "'target' must be a string"}, is_error=True)

        claimed = vendor_arg.strip().lower() if vendor_arg and vendor_arg.strip() else None
        if claimed == "owner":
            claimed = None
        action = action_arg.strip().lower() if action_arg and action_arg.strip() else "any"
        target = target_arg.strip() if target_arg else ""
        path = core.state_path(self.state_override)

        try:
            effective_vendor = core.resolve_effective_vendor(claimed)
            allowed, reason = core.is_allowed(
                vendor=claimed,
                action=action,
                target=target,
                state_file=path,
            )
            state = core.load_state(path, allow_init=False)
            master_panic = bool(state.get("master_panic", False))
        except (OSError, ValueError, RuntimeError) as exc:
            effective_vendor = ancestry.detect_vendor()
            allowed = False
            reason = f"KILLSWITCH ERROR: {type(exc).__name__}: {exc}"
            master_panic = True
            core.log_audit_event(
                "check_error",
                {"action": action, "target": target, "reason": reason, "via": "mcp"},
            )

        return _tool_result(
            {
                "allowed": allowed,
                "exit_code": core.EXIT_ALLOWED if allowed else core.EXIT_REFUSED,
                "reason": reason,
                "vendor": effective_vendor,
                "action": action,
                "target": target,
                "master_panic": master_panic,
                "state_path": str(path),
            }
        )

    def _tool_panic(self, arguments: dict[str, Any]) -> dict[str, Any]:
        reason_raw = arguments.get("reason")
        if not isinstance(reason_raw, str) or not reason_raw.strip():
            return _tool_result(
                {"ok": False, "error": "killswitch_panic requires a non-empty string 'reason'"},
                is_error=True,
            )
        reason = core._sanitize_audit_text(reason_raw.strip())
        path = core.state_path(self.state_override)
        actor = ancestry.detect_vendor()

        def _apply_panic(state: dict[str, Any]) -> None:
            state["master_panic"] = True
            state["note"] = reason

        core.mutate_state(path, _apply_panic, actor=f"{actor}-mcp-panic", allow_init=True)
        core.log_audit_event("panic_triggered", {"reason": reason, "actor": actor, "via": "mcp"})
        return _tool_result(
            {
                "ok": True,
                "action": "panic",
                "master_panic": True,
                "reason": reason,
                "actor": actor,
                "state_path": str(path),
                "note": (
                    "Master Panic activated. MCP is tighten-only; restore requires the human owner "
                    "via interactive CLI (`agent-killswitch resume`) or localhost Web UI."
                ),
            }
        )

    def _tool_vendor_off(self, arguments: dict[str, Any]) -> dict[str, Any]:
        vendor_raw = arguments.get("vendor")
        reason_raw = arguments.get("reason")
        if not isinstance(vendor_raw, str) or not vendor_raw.strip():
            return _tool_result(
                {"ok": False, "error": "killswitch_vendor_off requires a non-empty string 'vendor'"},
                is_error=True,
            )
        if reason_raw is not None and not isinstance(reason_raw, str):
            return _tool_result({"ok": False, "error": "'reason' must be a string"}, is_error=True)

        vendor = vendor_raw.strip().lower()
        if vendor == "owner" or not core.VENDOR_NAME_RE.fullmatch(vendor):
            return _tool_result({"ok": False, "error": f"Invalid vendor name {vendor!r}"}, is_error=True)

        actor = ancestry.detect_vendor()
        reason = reason_raw.strip() if reason_raw and reason_raw.strip() else f"Turned OFF via MCP by {actor}"
        path = core.state_path(self.state_override)

        def _apply_vendor_off(state: dict[str, Any]) -> None:
            vendors = state.setdefault("vendors", {})
            if vendor not in vendors or not isinstance(vendors[vendor], dict):
                vendors[vendor] = {
                    "title": vendor.capitalize(),
                    "enabled": False,
                    "reason": reason,
                    "updated_at": core.utc_now(),
                }
            else:
                vendors[vendor]["enabled"] = False
                vendors[vendor]["reason"] = reason
                vendors[vendor]["updated_at"] = core.utc_now()

        core.mutate_state(path, _apply_vendor_off, actor=f"{actor}-mcp")
        core.log_audit_event("vendor_disable", {"vendor": vendor, "reason": reason, "actor": actor, "via": "mcp"})
        return _tool_result(
            {
                "ok": True,
                "action": "vendor_off",
                "vendor": vendor,
                "enabled": False,
                "reason": reason,
                "actor": actor,
                "state_path": str(path),
            }
        )

    def _tool_scope_off(self, arguments: dict[str, Any]) -> dict[str, Any]:
        scope_raw = arguments.get("scope")
        reason_raw = arguments.get("reason")
        if not isinstance(scope_raw, str) or not scope_raw.strip():
            return _tool_result(
                {"ok": False, "error": "killswitch_scope_off requires a non-empty string 'scope'"},
                is_error=True,
            )
        if reason_raw is not None and not isinstance(reason_raw, str):
            return _tool_result({"ok": False, "error": "'reason' must be a string"}, is_error=True)

        scope = scope_raw.strip().lower()
        if not core.VENDOR_NAME_RE.fullmatch(scope):
            return _tool_result({"ok": False, "error": f"Invalid scope name {scope!r}"}, is_error=True)

        actor = ancestry.detect_vendor()
        reason = reason_raw.strip() if reason_raw and reason_raw.strip() else f"Scope disabled via MCP by {actor}"
        path = core.state_path(self.state_override)

        def _apply_scope_off(state: dict[str, Any]) -> None:
            state.setdefault("scopes", {})[scope] = False

        core.mutate_state(path, _apply_scope_off, actor=f"{actor}-mcp")
        core.log_audit_event(
            "scope_toggle",
            {"scope": scope, "enabled": False, "reason": reason, "actor": actor, "via": "mcp"},
        )
        return _tool_result(
            {
                "ok": True,
                "action": "scope_off",
                "scope": scope,
                "enabled": False,
                "reason": reason,
                "actor": actor,
                "state_path": str(path),
            }
        )

    def _dispatch_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "killswitch_status":
            return self._tool_status(arguments)
        if name == "killswitch_check":
            return self._tool_check(arguments)
        if name == "killswitch_panic":
            return self._tool_panic(arguments)
        if name == "killswitch_vendor_off":
            return self._tool_vendor_off(arguments)
        if name == "killswitch_scope_off":
            return self._tool_scope_off(arguments)

        actor = ancestry.detect_vendor()
        core.log_audit_event("mcp_tool_refused", {"tool": name, "actor": actor, "policy": "tighten-only"})
        if _is_restore_attempt(name):
            return _tool_result(
                {
                    "ok": False,
                    "policy": "tighten-only",
                    "error": (
                        f"REFUSED: tool {name!r} is disabled under the tighten-only MCP security policy. "
                        "Restore/unblock actions (resume, on, scope-on, net-restore, thaw, uninstall-hooks) "
                        "are owner-only via interactive CLI or the localhost Web UI."
                    ),
                },
                is_error=True,
            )
        return _tool_result(
            {
                "ok": False,
                "policy": "tighten-only",
                "error": (
                    f"REFUSED: unknown tool {name!r}. This MCP server enforces a tighten-only policy "
                    f"and only exposes: {', '.join(sorted(ALLOWED_TOOL_NAMES))}."
                ),
            },
            is_error=True,
        )

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        has_id = "id" in request
        req_id = request.get("id")
        method = request.get("method")
        if not isinstance(method, str) or not method:
            return _jsonrpc_error(req_id if has_id else None, INVALID_REQUEST, "Invalid Request: missing method")

        params = request.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            if not has_id:
                return None
            return _jsonrpc_error(req_id, INVALID_PARAMS, "Invalid params: expected JSON object")

        if method == "notifications/initialized" or method.startswith("notifications/"):
            if not has_id:
                return None
            return _jsonrpc_result(req_id, {})

        if method == "initialize":
            raw_proto = params.get("protocolVersion")
            proto = raw_proto.strip() if isinstance(raw_proto, str) and raw_proto.strip() else DEFAULT_PROTOCOL_VERSION
            result = {
                "protocolVersion": proto,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": _server_version()},
            }
            return _jsonrpc_result(req_id, result) if has_id else None

        if method == "ping":
            return _jsonrpc_result(req_id, {}) if has_id else None

        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": list(TOOLS)}) if has_id else None

        if method == "tools/call":
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or not tool_name.strip():
                if not has_id:
                    return None
                return _jsonrpc_error(req_id, INVALID_PARAMS, "Invalid params: tools/call requires string 'name'")
            tool_args = params.get("arguments")
            if tool_args is None:
                tool_args = {}
            elif not isinstance(tool_args, dict):
                if not has_id:
                    return None
                return _jsonrpc_error(req_id, INVALID_PARAMS, "Invalid params: 'arguments' must be an object")
            try:
                tool_res = self._dispatch_tool(tool_name.strip(), tool_args)
            except (OSError, ValueError, RuntimeError, TimeoutError) as exc:
                tool_res = _tool_result(
                    {"ok": False, "error": f"{type(exc).__name__}: {exc}"},
                    is_error=True,
                )
            return _jsonrpc_result(req_id, tool_res) if has_id else None

        if not has_id:
            return None
        return _jsonrpc_error(req_id, METHOD_NOT_FOUND, f"Method not found: {method}")

    def handle_line(self, raw_line: str) -> dict[str, Any] | None:
        text = raw_line.strip()
        if not text:
            return None
        try:
            decoded = json.loads(text)
        except json.JSONDecodeError as exc:
            return _jsonrpc_error(None, PARSE_ERROR, f"Parse error: {exc.msg}")
        if not isinstance(decoded, dict):
            return _jsonrpc_error(None, INVALID_REQUEST, "Invalid Request: expected JSON object")
        return self.handle_request(decoded)

    def serve_stdio(self, stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout
        for raw_line in in_stream:
            response = self.handle_line(raw_line)
            if response is not None:
                out_stream.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n")
                out_stream.flush()
        return 0


def serve_stdio(
    state_override: str | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    """Runs the tighten-only MCP server over newline-delimited JSON-RPC 2.0 stdio."""
    server = MCPServer(state_override=state_override)
    return server.serve_stdio(stdin=stdin, stdout=stdout)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-killswitch-mcp",
        description="Zero-dependency tighten-only MCP server (JSON-RPC 2.0 over stdio) for agent-killswitch.",
    )
    parser.add_argument("--state", help="Override state JSON path (default: ~/.agent-killswitch/state.json)")
    args = parser.parse_args(argv)
    return serve_stdio(state_override=args.state)


if __name__ == "__main__":
    sys.exit(main())
