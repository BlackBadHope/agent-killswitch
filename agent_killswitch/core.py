"""State management, audit log, evaluation gate, and CLI for agent-killswitch."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import ancestry

SCHEMA = "agent-killswitch/v1"
EXIT_ALLOWED = 0
EXIT_REFUSED = 3
LOG_ROTATE_BYTES = 5 * 1024 * 1024
VENDOR_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")

DEFAULT_HOME = Path.home() / ".agent-killswitch"
DEFAULT_STATE_FILE = DEFAULT_HOME / "state.json"
DEFAULT_LOG_FILE = DEFAULT_HOME / "audit.jsonl"

DEFAULT_VENDORS: dict[str, dict[str, Any]] = {
    "claude": {"enabled": True, "title": "Anthropic Claude Code", "reason": "Initial default"},
    "codex": {"enabled": True, "title": "OpenAI Codex CLI", "reason": "Initial default"},
    "cursor": {"enabled": True, "title": "Cursor Agent", "reason": "Initial default"},
    "antigravity": {"enabled": True, "title": "Google Antigravity", "reason": "Initial default"},
    "copilot": {"enabled": True, "title": "GitHub Copilot", "reason": "Initial default"},
    "aider": {"enabled": True, "title": "Aider", "reason": "Initial default"},
    "windsurf": {"enabled": True, "title": "Windsurf", "reason": "Initial default"},
    "grok": {"enabled": True, "title": "xAI Grok", "reason": "Initial default"},
    "gemini": {"enabled": True, "title": "Google Gemini CLI", "reason": "Initial default"},
    "service": {"enabled": True, "title": "Background Services", "reason": "Initial default"},
}

DEFAULT_SCOPES: dict[str, bool] = {
    "secrets": True,
    "ssh": True,
    "deploy": True,
    "git_push": True,
    "db_write": True,
}


class KillswitchRefusedError(RuntimeError):
    """Raised by check_or_refuse() when the killswitch denies an action."""


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def state_path(custom: str | None = None) -> Path:
    if custom:
        return Path(custom)
    env = os.environ.get("AGENT_KILLSWITCH_STATE")
    return Path(env) if env else DEFAULT_STATE_FILE


def log_path(custom: str | None = None) -> Path:
    if custom:
        return Path(custom)
    env = os.environ.get("AGENT_KILLSWITCH_LOG")
    return Path(env) if env else DEFAULT_LOG_FILE


def log_audit_event(action: str, details: dict[str, Any], path: Path | None = None) -> None:
    target_log = path or log_path()
    try:
        target_log.parent.mkdir(parents=True, exist_ok=True)
        try:
            if target_log.exists() and target_log.stat().st_size > LOG_ROTATE_BYTES:
                os.replace(target_log, target_log.with_name(target_log.name + ".1"))
        except OSError:
            return
        entry = {"ts": utc_now(), "action": action, **details}
        with target_log.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError as exc:
        print(f"agent-killswitch: warning: failed to write audit log: {exc}", file=sys.stderr)


def init_state() -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "master_panic": False,
        "updated_at": utc_now(),
        "updated_by": "system-init",
        "note": "Initial baseline killswitch configuration",
        "vendors": json.loads(json.dumps(DEFAULT_VENDORS)),
        "scopes": json.loads(json.dumps(DEFAULT_SCOPES)),
    }


def _read_text_retry(path: Path, attempts: int = 3) -> str:
    for attempt in range(attempts):
        try:
            return path.read_text(encoding="utf-8")
        except OSError:
            if attempt == attempts - 1:
                raise
            time.sleep(0.05)
    return ""


def save_state(path: Path, state: dict[str, Any], actor: str = "owner") -> None:
    state["updated_at"] = utc_now()
    state["updated_by"] = actor
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def load_state(path: Path, *, create_if_missing: bool = True) -> dict[str, Any]:
    if not path.exists():
        state = init_state()
        if create_if_missing:
            save_state(path, state, "init")
        return state
    try:
        data = json.loads(_read_text_retry(path))
        if not isinstance(data, dict):
            raise ValueError("state root must be a JSON object")
        data.setdefault("schema", SCHEMA)
        data.setdefault("master_panic", False)
        data.setdefault("vendors", {})
        for vendor, meta in DEFAULT_VENDORS.items():
            data["vendors"].setdefault(vendor, dict(meta))
        data.setdefault("scopes", dict(DEFAULT_SCOPES))
        return data
    except (OSError, ValueError, TypeError) as exc:
        print(f"agent-killswitch: error reading state from {path}: {exc}; failing CLOSED", file=sys.stderr)
        state = init_state()
        state["master_panic"] = True
        state["updated_by"] = "state-error"
        state["note"] = (
            f"State file unreadable ({type(exc).__name__}); failing closed. "
            "Owner: run 'agent-killswitch resume' to rewrite it."
        )
        return state


def is_allowed(
    vendor: str | None = None,
    action: str = "any",
    target: str = "",
    state_file: Path | None = None,
) -> tuple[bool, str]:
    """Evaluates whether an action is allowed under the current killswitch state."""
    path = state_file or state_path()
    state = load_state(path)
    detected = vendor or ancestry.detect_vendor()

    if detected == "owner":
        return True, "owner: interactive human execution unrestricted"

    if state.get("master_panic", False):
        reason = f"MASTER PANIC ACTIVE: all AI agent access is blocked ({state.get('note', '')})"
        log_audit_event("block", {"vendor": detected, "action": action, "target": target, "reason": reason})
        return False, reason

    if detected == "unknown_llm":
        reason = "UNKNOWN_LLM: caller has an unrecognized or orphaned process ancestry"
        log_audit_event(
            "block",
            {
                "vendor": detected,
                "action": action,
                "target": target,
                "reason": reason,
                "ancestors": ancestry.get_process_ancestor_names(),
            },
        )
        return False, reason

    vendors = state.get("vendors", {})
    vendor_info = vendors.get(detected)
    if not vendor_info or not vendor_info.get("enabled", True):
        v_reason = vendor_info.get("reason", "Vendor switch turned off") if vendor_info else "Vendor not registered"
        reason = f"KILLSWITCH OFF: access for vendor '{detected}' is disabled ({v_reason})"
        log_audit_event("block", {"vendor": detected, "action": action, "target": target, "reason": reason})
        return False, reason

    scopes = state.get("scopes", {})
    if action in scopes and not scopes[action]:
        reason = f"SCOPE DISABLED: scope '{action}' is currently disabled for all agents"
        log_audit_event("block", {"vendor": detected, "action": action, "target": target, "reason": reason})
        return False, reason

    return True, f"allowed for {detected}"


def check_or_refuse(
    action: str = "any",
    target: str = "",
    state_file: Path | None = None,
) -> None:
    """Raises KillswitchRefusedError when the caller is blocked."""
    allowed, reason = is_allowed(action=action, target=target, state_file=state_file)
    if not allowed:
        raise KillswitchRefusedError(reason)


# --------------------------------------------------------------------------- CLI commands


def admin_actor(action: str, owner_only: bool) -> str | None:
    actor = ancestry.detect_vendor()
    if owner_only and actor != "owner":
        log_audit_event(
            "admin_denied",
            {
                "actor": actor,
                "admin_action": action,
                "ancestors": ancestry.get_process_ancestor_names(),
            },
        )
        print(
            f"agent-killswitch: REFUSED: '{action}' restores access and is owner-only "
            f"(caller detected as {actor}). Use an interactive owner shell or the web dashboard.",
            file=sys.stderr,
        )
        return None
    return actor


def cmd_status(args: argparse.Namespace) -> int:
    path = state_path(args.state)
    state = load_state(path, create_if_missing=False)
    detected = ancestry.detect_vendor()
    master = bool(state.get("master_panic", False))

    if getattr(args, "json", False):
        print(
            json.dumps(
                {
                    "caller": detected,
                    "ancestors": ancestry.get_process_ancestor_names(),
                    "state_file": str(path),
                    "state": state,
                },
                indent=2,
            )
        )
        return 0

    label = "[MASTER PANIC: ALL AGENTS BLOCKED]" if master else "[NORMAL: PER-VENDOR POLICY]"
    print("=" * 68)
    print("  agent-killswitch — Local AI Coding Agent Killswitch")
    print(f"  Status:  {label}")
    print(f"  State:   {path}")
    print(f"  Updated: {state.get('updated_at')} by {state.get('updated_by')}")
    if state.get("note"):
        print(f"  Note:    {state.get('note')}")
    print("=" * 68)
    print(f"  Caller detected as: [{detected.upper()}]")
    print(f"  Process chain: {' <- '.join(ancestry.get_process_ancestor_names()) or 'n/a'}")
    print("-" * 68)
    print(f"  {'VENDOR':<14} {'TITLE':<24} {'STATE':<15} {'REASON'}")
    print("-" * 68)
    for vendor, info in state.get("vendors", {}).items():
        raw_enabled = bool(info.get("enabled", True))
        if master and raw_enabled:
            state_str = "BLOCKED(PANIC)"
        elif raw_enabled:
            state_str = "ENABLED"
        else:
            state_str = "DISABLED"
        print(f"  {vendor:<14} {info.get('title', vendor):<24} {state_str:<15} {info.get('reason', '')}")
    print("-" * 68)
    print("  Scopes:")
    for scope, sc_enabled in state.get("scopes", {}).items():
        sc_str = "ACTIVE" if sc_enabled and not master else "DISABLED"
        print(f"    - {scope:<14}: {sc_str}")
    print("=" * 68)
    return 0


def cmd_set_vendor(args: argparse.Namespace, enabled: bool) -> int:
    vendor = args.vendor.lower().strip()
    if not VENDOR_NAME_RE.fullmatch(vendor):
        print(f"agent-killswitch: invalid vendor name {vendor!r}", file=sys.stderr)
        return 2
    actor = admin_actor(("on " if enabled else "off ") + vendor, owner_only=enabled)
    if actor is None:
        return EXIT_REFUSED

    path = state_path(args.state)
    state = load_state(path)
    reason = args.reason or f"Turned {'ON' if enabled else 'OFF'} by {actor}"
    if vendor not in state.get("vendors", {}):
        state.setdefault("vendors", {})[vendor] = {
            "title": vendor.capitalize(),
            "enabled": enabled,
            "reason": reason,
            "updated_at": utc_now(),
        }
    else:
        state["vendors"][vendor]["enabled"] = enabled
        state["vendors"][vendor]["reason"] = reason
        state["vendors"][vendor]["updated_at"] = utc_now()

    save_state(path, state, actor=f"{actor}-cli")
    log_audit_event(
        "vendor_enable" if enabled else "vendor_disable",
        {"vendor": vendor, "reason": reason, "actor": actor},
    )
    status_str = "ENABLED (ON)" if enabled else "DISABLED (OFF - KILLSWITCH ACTIVE)"
    print(f"agent-killswitch: vendor '{vendor}' is now {status_str}")
    return 0


def cmd_set_scope(args: argparse.Namespace, enabled: bool) -> int:
    scope = args.scope.lower().strip()
    if not VENDOR_NAME_RE.fullmatch(scope):
        print(f"agent-killswitch: invalid scope name {scope!r}", file=sys.stderr)
        return 2
    actor = admin_actor(("scope-on " if enabled else "scope-off ") + scope, owner_only=enabled)
    if actor is None:
        return EXIT_REFUSED

    path = state_path(args.state)
    state = load_state(path)
    state.setdefault("scopes", {})[scope] = enabled
    save_state(path, state, actor=f"{actor}-cli")
    log_audit_event("scope_toggle", {"scope": scope, "enabled": enabled, "actor": actor})
    print(f"agent-killswitch: scope '{scope}' is now {'ACTIVE' if enabled else 'DISABLED'}")
    return 0


def cmd_panic(args: argparse.Namespace) -> int:
    path = state_path(args.state)
    state = load_state(path)
    actor = ancestry.detect_vendor()
    state["master_panic"] = True
    state["note"] = args.reason or f"EMERGENCY PANIC TRIGGERED BY {actor.upper()}"
    save_state(path, state, actor=f"{actor}-panic")
    log_audit_event("panic_triggered", {"reason": state["note"], "actor": actor})
    print("!" * 68)
    print("  MASTER KILLSWITCH ACTIVATED: ALL AI AGENT ACCESS IS CUT OFF")
    print(f"  Reason: {state['note']}")
    print("!" * 68)
    return 0


def cmd_resume(args: argparse.Namespace) -> int:
    if admin_actor("resume", owner_only=True) is None:
        return EXIT_REFUSED
    path = state_path(args.state)
    state = load_state(path)
    state["master_panic"] = False
    state["note"] = args.reason or "Normal operations resumed by owner"
    save_state(path, state, actor="owner-resume")
    log_audit_event("panic_cleared", {"reason": state["note"]})
    print("=" * 68)
    print("  Master Panic CLEARED. Returned to per-vendor policy.")
    print("=" * 68)
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    claimed = args.vendor if args.vendor and args.vendor.lower() != "owner" else None
    try:
        allowed, reason = is_allowed(
            vendor=claimed,
            action=args.action or "any",
            target=args.target or "",
            state_file=state_path(args.state),
        )
        for extra in args.also_state or []:
            if allowed and Path(extra).is_file():
                allowed, reason = is_allowed(
                    vendor=claimed,
                    action=args.action or "any",
                    target=args.target or "",
                    state_file=Path(extra),
                )
    except (OSError, ValueError, RuntimeError) as exc:
        allowed, reason = False, f"KILLSWITCH ERROR: {type(exc).__name__}: {exc}"
        log_audit_event(
            "check_error",
            {"action": args.action or "any", "target": args.target or "", "reason": reason},
        )

    if args.match_blocked:
        if not allowed:
            print(f"KILLSWITCH BLOCKED: {reason}", file=sys.stderr)
            return 0
        return 1

    if allowed:
        if args.verbose:
            print(f"ALLOWED: {reason}")
        return EXIT_ALLOWED
    print(f"REFUSED BY KILLSWITCH: {reason}", file=sys.stderr)
    return EXIT_REFUSED


def cmd_serve(args: argparse.Namespace) -> int:
    from .web import serve_dashboard

    return serve_dashboard(host=args.host, port=args.port, state_override=args.state)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-killswitch",
        description="OS process-tree killswitch for autonomous AI coding agents.",
    )
    parser.add_argument("--state", help="Override state JSON path (default: ~/.agent-killswitch/state.json)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status", help="Show current killswitch state and detected caller")
    p_status.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p_status.set_defaults(func=cmd_status)

    p_on = sub.add_parser("on", help="Enable access for a vendor (owner-only)")
    p_on.add_argument("vendor", help="Vendor ID (e.g. claude, codex, cursor, antigravity)")
    p_on.add_argument("--reason", help="Audit log reason")
    p_on.set_defaults(func=lambda a: cmd_set_vendor(a, True))

    p_off = sub.add_parser("off", help="Disable access for a vendor immediately")
    p_off.add_argument("vendor", help="Vendor ID")
    p_off.add_argument("--reason", help="Audit log reason")
    p_off.set_defaults(func=lambda a: cmd_set_vendor(a, False))

    p_s_on = sub.add_parser("scope-on", help="Enable an action scope (owner-only)")
    p_s_on.add_argument("scope", help="Scope name (e.g. secrets, ssh, deploy, git_push)")
    p_s_on.set_defaults(func=lambda a: cmd_set_scope(a, True))

    p_s_off = sub.add_parser("scope-off", help="Disable an action scope for all agents")
    p_s_off.add_argument("scope", help="Scope name")
    p_s_off.set_defaults(func=lambda a: cmd_set_scope(a, False))

    p_panic = sub.add_parser("panic", help="MASTER RED BUTTON: block all AI agents immediately")
    p_panic.add_argument("--reason", help="Audit log reason")
    p_panic.set_defaults(func=cmd_panic)

    p_resume = sub.add_parser("resume", help="Clear master panic (owner-only)")
    p_resume.add_argument("--reason", help="Audit log reason")
    p_resume.set_defaults(func=cmd_resume)

    p_check = sub.add_parser("check", help="Gate check for hooks/scripts (exit 0 allowed, 3 refused)")
    p_check.add_argument("--vendor", help="Override vendor check (cannot claim 'owner')")
    p_check.add_argument("--action", default="any", help="Action scope to check (e.g. ssh, deploy)")
    p_check.add_argument("--target", default="", help="Optional target label for audit log")
    p_check.add_argument("--also-state", action="append", help="Additional state file(s) to enforce")
    p_check.add_argument(
        "--match-blocked",
        action="store_true",
        help="Invert exit code for OpenSSH `Match exec` (exit 0 when BLOCKED)",
    )
    p_check.add_argument("-v", "--verbose", action="store_true", help="Print ALLOWED line on pass")
    p_check.set_defaults(func=cmd_check)

    p_serve = sub.add_parser("serve", help="Run localhost web UI dashboard")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8787, help="Bind port (default: 8787)")
    p_serve.set_defaults(func=cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
