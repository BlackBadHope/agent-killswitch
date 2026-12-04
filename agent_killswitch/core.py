"""State management, audit log, evaluation gate, and CLI for agent-killswitch."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import ancestry, breakglass, cloud, hooks, network

SCHEMA = "agent-killswitch/v1"
EXIT_ALLOWED = 0
EXIT_HOOK_BLOCK = 2
EXIT_REFUSED = 3
HOOK_FORMATS: tuple[str, ...] = ("none", "claude", "cursor", "codex", "gemini", "antigravity")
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
    "cline": {"enabled": True, "title": "Cline", "reason": "Initial default"},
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


_AUDIT_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f<>]")


def _sanitize_audit_text(val: Any, max_len: int = 400) -> Any:
    """Strips control chars and angle brackets to prevent log injection / XSS."""
    if not isinstance(val, str):
        return val
    return _AUDIT_CONTROL_RE.sub("", val)[:max_len]


def _sanitize_audit_value(val: Any, max_len: int = 400) -> Any:
    if isinstance(val, str):
        return _sanitize_audit_text(val, max_len)
    if isinstance(val, list):
        return [_sanitize_audit_text(item, max_len) if isinstance(item, str) else item for item in val]
    if isinstance(val, dict):
        return {
            _sanitize_audit_text(str(k), 64): _sanitize_audit_value(v, max_len)
            for k, v in val.items()
        }
    return val


def log_audit_event(action: str, details: dict[str, Any], path: Path | None = None) -> None:
    target_log = path or log_path()
    try:
        target_log.parent.mkdir(parents=True, exist_ok=True)
        try:
            if target_log.exists() and target_log.stat().st_size > LOG_ROTATE_BYTES:
                os.replace(target_log, target_log.with_name(target_log.name + ".1"))
        except OSError:
            return
        safe_details = {
            _sanitize_audit_text(str(k), 64): _sanitize_audit_value(v)
            for k, v in details.items()
        }
        entry = {"ts": utc_now(), "action": _sanitize_audit_text(str(action), 64), **safe_details}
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
        "breakglass": breakglass.default_section(),
    }


STATE_LOCK_TIMEOUT = 10.0
STATE_LOCK_STALE_SECONDS = 30.0
_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[str, threading.Lock] = {}


def _thread_lock_for(path: Path) -> threading.Lock:
    key = str(path.resolve())
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _THREAD_LOCKS[key] = lock
        return lock


@contextmanager
def state_lock(
    path: Path,
    timeout: float = STATE_LOCK_TIMEOUT,
    *,
    stale_after: float = STATE_LOCK_STALE_SECONDS,
) -> Iterator[None]:
    """Cross-platform exclusive `.lock` file with stale-lock recovery protecting state RMW transitions."""
    lock_path = path.with_name(f"{path.name}.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    effective_timeout = max(0.05, float(timeout))
    effective_stale = max(0.05, float(stale_after))
    deadline = time.monotonic() + effective_timeout
    tlock = _thread_lock_for(lock_path)
    if not tlock.acquire(timeout=effective_timeout):
        raise TimeoutError(f"Timed out waiting for in-process lock on {path}")
    acquired = False
    try:
        delay = 0.005
        while True:
            try:
                fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                try:
                    os.write(fd, f"{os.getpid()}:{time.time():.6f}".encode("ascii"))
                finally:
                    os.close(fd)
                acquired = True
                break
            except FileExistsError:
                try:
                    st = lock_path.stat()
                    if (time.time() - st.st_mtime) >= effective_stale:
                        lock_path.unlink(missing_ok=True)
                        continue
                except FileNotFoundError:
                    continue
                except OSError:
                    pass
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Timed out waiting for file lock on {path}") from None
                time.sleep(delay)
                delay = min(delay * 1.5, 0.025)
        yield
    finally:
        if acquired:
            try:
                lock_path.unlink(missing_ok=True)
            except OSError:
                pass
        tlock.release()


def _atomic_replace(tmp: Path, path: Path, *, attempts: int = 12) -> None:
    """Replaces `path` with `tmp`, retrying transient Windows PermissionError with backoff."""
    for attempt in range(attempts):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if attempt == attempts - 1:
                raise
            time.sleep(min(0.005 * (2**attempt), 0.1))


def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.stem}.",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp_path = Path(tf.name)
            tf.write(payload)
            tf.flush()
            os.fsync(tf.fileno())
        _atomic_replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _read_text_retry(path: Path, attempts: int = 10) -> str:
    for attempt in range(attempts):
        try:
            return path.read_text(encoding="utf-8-sig")
        except OSError:
            if attempt == attempts - 1:
                raise
            time.sleep(min(0.01 * (attempt + 1), 0.05))
    return ""


def _save_state_unlocked(path: Path, state: dict[str, Any], actor: str = "owner") -> None:
    state["updated_at"] = utc_now()
    state["updated_by"] = _sanitize_audit_text(str(actor), 64)
    _write_json_atomic(path, state)


def save_state(path: Path, state: dict[str, Any], actor: str = "owner") -> None:
    with state_lock(path):
        _save_state_unlocked(path, state, actor=actor)


def _missing_state_fail_closed(path: Path) -> dict[str, Any]:
    print(f"agent-killswitch: state file {path} does not exist; failing CLOSED", file=sys.stderr)
    state = init_state()
    state["master_panic"] = True
    state["updated_by"] = "state-missing"
    state["note"] = (
        f"State file missing ({path}); failing CLOSED. "
        "Owner: run 'agent-killswitch init' or 'agent-killswitch resume' to initialize."
    )
    return state


def _load_state_unlocked(
    path: Path,
    *,
    allow_init: bool = False,
    persist_init: bool = True,
) -> dict[str, Any]:
    if not path.exists():
        if allow_init:
            state = init_state()
            if persist_init:
                _save_state_unlocked(path, state, "init")
            return state
        return _missing_state_fail_closed(path)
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
        breakglass.normalize(data)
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


def load_state(
    path: Path,
    *,
    allow_init: bool = False,
    create_if_missing: bool | None = None,
) -> dict[str, Any]:
    """Loads killswitch state, failing CLOSED with `master_panic=True` when missing unless `allow_init=True`."""
    effective_init = allow_init if create_if_missing is None else bool(create_if_missing)
    if not path.exists():
        if effective_init:
            with state_lock(path):
                return _load_state_unlocked(path, allow_init=True, persist_init=True)
        return _missing_state_fail_closed(path)
    return _load_state_unlocked(path, allow_init=False)


def mutate_state(
    path: Path,
    fn: Callable[[dict[str, Any]], Any],
    *,
    actor: str = "owner",
    timeout: float = STATE_LOCK_TIMEOUT,
    allow_init: bool = False,
) -> dict[str, Any]:
    """Atomically performs a locked read-modify-write mutation on `state.json`.

    If `fn(state)` returns `False` explicitly, the write is skipped.
    """
    with state_lock(path, timeout=timeout):
        state = _load_state_unlocked(path, allow_init=allow_init, persist_init=False)
        res = fn(state)
        if res is not False:
            _save_state_unlocked(path, state, actor=actor)
        return state


def format_hook_refusal(hook_format: str, reason: str) -> str:
    """Builds exact vendor-compatible blocking JSON payload for stdout."""
    fmt = hook_format.strip().lower()
    if fmt == "antigravity":
        payload: dict[str, Any] = {"decision": "deny", "reason": reason}
    elif fmt == "cursor":
        payload = {"continue": False, "permission": "deny", "userMessage": reason}
    else:
        # claude, codex, gemini
        payload = {"decision": "block", "reason": reason}
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def resolve_effective_vendor(claimed: str | None = None) -> str:
    """Resolves effective caller vendor without allowing `--vendor` to spoof OS ancestry.

    Always calls `ancestry.detect_vendor()` first:
    - If OS ancestry detects a concrete LLM/service vendor, `--vendor` can NEVER override it.
    - If OS ancestry is `unknown_llm`, `--vendor` can specify a non-owner vendor (never `owner`).
    - If OS ancestry is `owner`, `--vendor` may be used for owner policy testing.
    """
    os_detected = ancestry.detect_vendor()
    clean_claimed = claimed.strip().lower() if claimed and claimed.strip() else None
    if os_detected not in ("owner", "unknown_llm"):
        return os_detected
    if clean_claimed and (clean_claimed != "owner" or os_detected == "owner"):
        return clean_claimed
    return os_detected


def is_allowed(
    vendor: str | None = None,
    action: str = "any",
    target: str = "",
    state_file: Path | None = None,
    *,
    cloud_url: str | None = None,
    license_key: str | None = None,
    cloud_fail_closed: bool = False,
    cloud_fetcher: cloud.CloudFetcher | None = None,
) -> tuple[bool, str]:
    """Evaluates whether an action is allowed under local + optional cloud killswitch state."""
    path = state_file or state_path()
    detected = resolve_effective_vendor(vendor)

    if detected == "owner":
        return True, "owner: interactive human execution unrestricted"

    # Optional Cloud Control Plane sync (TTL-cached) or previously cached remote policy
    resolved_key = cloud.resolve_license_key(license_key)
    resolved_url = cloud.resolve_cloud_url(cloud_url, default_if_empty=bool(resolved_key))
    cloud_state: dict[str, Any] | None = None
    if resolved_url and resolved_key:
        sync_kwargs: dict[str, Any] = {
            "state_file": path,
            "cloud_url": resolved_url,
            "license_key": resolved_key,
        }
        if cloud_fetcher is not None:
            sync_kwargs["fetcher"] = cloud_fetcher
        sync_res = cloud.sync_cloud_state(**sync_kwargs)
        if not sync_res["ok"] and cloud_fail_closed:
            reason = f"CLOUD UNREACHABLE (fail-closed): {sync_res.get('error') or 'sync failed'}"
            log_audit_event("block", {"vendor": detected, "action": action, "target": target, "reason": reason})
            return False, reason
        cloud_state = sync_res.get("state")
    elif cloud_fail_closed and (resolved_url or cloud_url):
        reason = "CLOUD UNREACHABLE (fail-closed): missing INTEGRITY_LICENSE_KEY / --license-key"
        log_audit_event("block", {"vendor": detected, "action": action, "target": target, "reason": reason})
        return False, reason
    else:
        try:
            cached = cloud.load_cloud_cache(path, raise_on_corrupt=cloud_fail_closed)
        except cloud.CorruptCloudCacheError as exc:
            reason = f"CLOUD CACHE CORRUPT (fail-closed): {exc}"
            log_audit_event("block", {"vendor": detected, "action": action, "target": target, "reason": reason})
            return False, reason
        if cached:
            cloud_state = cached.get("state")

    state = load_state(path, allow_init=False)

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

    cloud_ok, cloud_reason = cloud.evaluate_cloud_state(
        detected_vendor=detected,
        action=action,
        cloud_state=cloud_state,
    )
    if not cloud_ok and cloud_reason:
        log_audit_event("block", {"vendor": detected, "action": action, "target": target, "reason": cloud_reason})
        return False, cloud_reason

    vendors = state.get("vendors", {})
    vendor_info = vendors.get(detected)
    bg_ok, bg_reason = breakglass.evaluate(state, detected, action)
    vendor_off = not vendor_info or not vendor_info.get("enabled", True)
    scope_off = action in state.get("scopes", {}) and not state["scopes"][action]
    if bg_ok and (vendor_off or scope_off):
        log_audit_event(
            "breakglass_allow",
            {"vendor": detected, "requested_action": action, "target": target, "reason": bg_reason},
        )
        return True, f"BREAK-GLASS allowed for {detected} ({bg_reason})"
    if vendor_off:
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


# --------------------------------------------------------------------------- Break-Glass CLI


def cmd_breakglass(args: argparse.Namespace) -> int:
    """Vendor-agnostic Break-Glass. Opening/granting is owner-only; closing is open to all."""
    sub = args.bg_cmd
    path = state_path(_effective_state(args))
    if sub == "status":
        state = load_state(path, allow_init=False)
        summary = breakglass.summarize(state)
        if getattr(args, "json", False):
            print(json.dumps(summary, indent=2))
            return 0
        print(f"  Break-Glass: {'ENABLED' if summary['enabled'] else 'OFF (default)'}"
              f" (max TTL {summary['max_ttl_min']} min)")
        if summary["master_panic"]:
            print("  MASTER PANIC ACTIVE: all grants are overridden")
        for v, g in summary["grants"].items():
            print(f"    - {v:<14} {g.get('status')}  until {g.get('expires_at')}  {g.get('reason', '')}")
        if not summary["grants"]:
            print("    (no grants)")
        return 0

    opening = sub in ("on", "grant")
    actor = admin_actor(f"breakglass {sub}", owner_only=opening)
    if actor is None:
        return EXIT_REFUSED
    out: dict[str, Any] = {}

    if sub == "grant":
        vendor = args.vendor.lower().strip()
        if not VENDOR_NAME_RE.fullmatch(vendor):
            print(f"agent-killswitch: invalid vendor name {vendor!r}", file=sys.stderr)
            return 2
        reason = _sanitize_audit_text(args.reason or "")
        if not reason:
            print("agent-killswitch: --reason is required for a break-glass grant", file=sys.stderr)
            return 2
        scopes = [s.strip() for s in (args.scope or []) if s.strip()]

        def _apply(state: dict[str, Any]) -> None:
            sec = breakglass.normalize(state)
            if not sec["enabled"]:
                raise KillswitchRefusedError("break-glass is OFF; run: agent-killswitch breakglass on")
            sec["grants"][vendor] = breakglass.make_grant(
                sec, ttl_min=args.ttl, reason=reason, actor=actor, scopes=scopes
            )
            out.update(sec["grants"][vendor])

        try:
            mutate_state(path, _apply, actor=f"{actor}-cli")
        except (KillswitchRefusedError, ValueError) as exc:
            print(f"agent-killswitch: REFUSED: {exc}", file=sys.stderr)
            return EXIT_REFUSED
        log_audit_event(
            "breakglass_grant",
            {"vendor": vendor, "reason": reason, "actor": actor, "ttl_min": args.ttl,
             "expires_at": out.get("expires_at"), "scopes": out.get("scopes")},
        )
        print(f"agent-killswitch: break-glass GRANTED to \x27{vendor}\x27 until {out.get('expires_at')}")
        return 0

    if sub == "revoke":
        if not args.all and not args.vendor:
            print("agent-killswitch: specify a vendor or --all", file=sys.stderr)
            return 2
        removed: list[str] = []

        def _revoke(state: dict[str, Any]) -> None:
            sec = breakglass.normalize(state)
            targets = list(sec["grants"]) if args.all else [args.vendor.lower().strip()]
            for t in targets:
                if sec["grants"].pop(t, None) is not None:
                    removed.append(t)

        mutate_state(path, _revoke, actor=f"{actor}-cli")
        log_audit_event("breakglass_revoke", {"vendors": removed, "all": bool(args.all), "actor": actor})
        print(f"agent-killswitch: break-glass revoked: {', '.join(removed) or '(none)'}")
        return 0

    enabled = sub == "on"

    def _toggle(state: dict[str, Any]) -> None:
        sec = breakglass.normalize(state)
        sec["enabled"] = enabled
        if not enabled:
            sec["grants"] = {}

    mutate_state(path, _toggle, actor=f"{actor}-cli")
    log_audit_event("breakglass_enable" if enabled else "breakglass_disable", {"actor": actor})
    print(f"agent-killswitch: break-glass is now {'ENABLED' if enabled else 'OFF (all grants cleared)'}")
    return 0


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


def cmd_init(args: argparse.Namespace) -> int:
    if admin_actor("init", owner_only=True) is None:
        return EXIT_REFUSED
    path = state_path(_effective_state(args))
    existed = path.exists()
    load_state(path, allow_init=True)
    log_audit_event("state_init", {"state_file": str(path), "existed": existed, "actor": "owner"})
    if existed:
        print(f"agent-killswitch: state already initialized at {path}")
    else:
        print(f"agent-killswitch: initialized baseline state at {path}")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    path = state_path(_effective_state(args))
    state = load_state(path, allow_init=False)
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

    path = state_path(_effective_state(args))
    reason = _sanitize_audit_text(args.reason or f"Turned {'ON' if enabled else 'OFF'} by {actor}")

    def _apply_vendor(state: dict[str, Any]) -> None:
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

    mutate_state(path, _apply_vendor, actor=f"{actor}-cli")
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

    path = state_path(_effective_state(args))

    def _apply_scope(state: dict[str, Any]) -> None:
        state.setdefault("scopes", {})[scope] = enabled

    mutate_state(path, _apply_scope, actor=f"{actor}-cli")
    log_audit_event("scope_toggle", {"scope": scope, "enabled": enabled, "actor": actor})
    print(f"agent-killswitch: scope '{scope}' is now {'ACTIVE' if enabled else 'DISABLED'}")
    return 0


def _effective_state(args: argparse.Namespace) -> str | None:
    return getattr(args, "sub_state", None) or getattr(args, "state", None)


def cmd_panic(args: argparse.Namespace) -> int:
    path = state_path(_effective_state(args))
    actor = ancestry.detect_vendor()
    dry_run = bool(getattr(args, "dry_run", False))
    want_network = bool(getattr(args, "network", False))
    want_freeze = bool(getattr(args, "freeze", False))
    note = _sanitize_audit_text(args.reason or f"EMERGENCY PANIC TRIGGERED BY {actor.upper()}")

    if not dry_run:
        def _apply_panic(state: dict[str, Any]) -> None:
            state["master_panic"] = True
            state["note"] = note

        mutate_state(path, _apply_panic, actor=f"{actor}-panic", allow_init=True)
        log_audit_event(
            "panic_triggered",
            {"reason": note, "actor": actor, "network": want_network, "freeze": want_freeze},
        )
        print("!" * 68)
        print("  MASTER KILLSWITCH ACTIVATED: ALL AI AGENT ACCESS IS CUT OFF")
        print(f"  Reason: {note}")
        print("!" * 68)
    else:
        print(f"[DRY-RUN] Would activate Master Panic in {path} (reason: {note})")

    rc = 0
    if want_network:
        try:
            plan = network.net_cut(
                endpoints_file=getattr(args, "endpoints_file", None),
                allow_hosts=getattr(args, "allow_host", None),
                block_binaries=getattr(args, "block_binaries", None),
                dry_run=dry_run,
            )
        except (OSError, ValueError) as exc:
            print(f"agent-killswitch: net-cut error: {exc}", file=sys.stderr)
            return 2
        _print_network_plan(plan, as_json=False)
        if not plan.ok:
            rc = 1
        elif not dry_run:
            log_audit_event("net_cut", {"actor": actor, "backend": plan.backend, "via": "panic"})

    if want_freeze:
        try:
            res = network.freeze_or_thaw_agents(
                thaw=False,
                vendor_filter=getattr(args, "vendor", None),
                dry_run=dry_run,
            )
        except ValueError as exc:
            print(f"agent-killswitch: freeze error: {exc}", file=sys.stderr)
            return 2
        _print_freeze_result(res, as_json=False)
        if not res.get("ok", True):
            rc = 1
        elif not dry_run:
            log_audit_event("freeze", {"actor": actor, "count": len(res.get("affected", [])), "via": "panic"})

    return rc


def cmd_resume(args: argparse.Namespace) -> int:
    if admin_actor("resume", owner_only=True) is None:
        return EXIT_REFUSED
    path = state_path(_effective_state(args))
    dry_run = bool(getattr(args, "dry_run", False))
    want_network = bool(getattr(args, "network", False))
    want_thaw = bool(getattr(args, "thaw", False))
    note = _sanitize_audit_text(args.reason or "Normal operations resumed by owner")

    if not dry_run:
        def _apply_resume(state: dict[str, Any]) -> None:
            state["master_panic"] = False
            state["note"] = note

        mutate_state(path, _apply_resume, actor="owner-resume", allow_init=True)
        log_audit_event("panic_cleared", {"reason": note, "network": want_network, "thaw": want_thaw})
        print("=" * 68)
        print("  Master Panic CLEARED. Returned to per-vendor policy.")
        print("=" * 68)
    else:
        print(f"[DRY-RUN] Would clear Master Panic in {path} (reason: {note})")

    rc = 0
    if want_network:
        plan = network.net_restore(dry_run=dry_run)
        _print_network_plan(plan, as_json=False)
        if not plan.ok:
            rc = 1
        elif not dry_run:
            log_audit_event("net_restore", {"actor": "owner", "backend": plan.backend, "via": "resume"})

    if want_thaw:
        try:
            res = network.freeze_or_thaw_agents(
                thaw=True,
                vendor_filter=getattr(args, "vendor", None),
                dry_run=dry_run,
            )
        except ValueError as exc:
            print(f"agent-killswitch: thaw error: {exc}", file=sys.stderr)
            return 2
        _print_freeze_result(res, as_json=False)
        if not res.get("ok", True):
            rc = 1
        elif not dry_run:
            log_audit_event("thaw", {"actor": "owner", "count": len(res.get("affected", [])), "via": "resume"})

    return rc


def _print_hook_results(
    action: str,
    results: list[hooks.HookResult],
    *,
    dry_run: bool,
    as_json: bool,
    home: Path,
) -> int:
    had_error = any(r.status == "error" for r in results)
    if as_json:
        print(
            json.dumps(
                {
                    "action": action,
                    "dry_run": dry_run,
                    "home": str(home),
                    "ok": not had_error,
                    "results": [r.to_dict() for r in results],
                },
                indent=2,
            )
        )
        return 1 if had_error else 0

    prefix = "[DRY-RUN] " if dry_run else ""
    for item in results:
        suffix = f" (backup: {item.backup})" if item.backup else ""
        if item.error:
            print(f"{prefix}{item.target:<12} ERROR: {item.path} — {item.error}", file=sys.stderr)
        else:
            print(f"{prefix}{item.target:<12} {item.status:<16} {item.path}{suffix}")
    return 1 if had_error else 0


def cmd_install_hooks(args: argparse.Namespace) -> int:
    if getattr(args, "uninstall", False):
        return cmd_uninstall_hooks(args)
    targets = hooks.select_targets(
        claude=bool(args.claude),
        codex=bool(args.codex),
        cursor=bool(args.cursor),
        gemini=bool(getattr(args, "gemini", False)),
        antigravity=bool(args.antigravity),
        all_targets=bool(args.all),
    )
    if not targets:
        print(
            "agent-killswitch: specify at least one target "
            "(--claude, --codex, --cursor, --gemini, --antigravity) or --all",
            file=sys.stderr,
        )
        return 2
    home = hooks.resolve_home(args.home)
    try:
        results = hooks.install_hooks(
            targets,
            home_override=home,
            state_override=_effective_state(args),
            action=getattr(args, "action", None),
            dry_run=bool(args.dry_run),
        )
    except ValueError as exc:
        print(f"agent-killswitch: {exc}", file=sys.stderr)
        return 2

    if not args.dry_run and any(r.changed for r in results):
        log_audit_event(
            "hooks_install",
            {
                "actor": ancestry.detect_vendor(),
                "targets": [r.target for r in results if r.changed],
                "home": str(home),
            },
        )
    return _print_hook_results("install-hooks", results, dry_run=bool(args.dry_run), as_json=bool(args.json), home=home)


def cmd_uninstall_hooks(args: argparse.Namespace) -> int:
    if admin_actor("uninstall-hooks", owner_only=True) is None:
        return EXIT_REFUSED
    targets = hooks.select_targets(
        claude=bool(args.claude),
        codex=bool(args.codex),
        cursor=bool(args.cursor),
        gemini=bool(getattr(args, "gemini", False)),
        antigravity=bool(args.antigravity),
        all_targets=bool(args.all),
    )
    if not targets:
        print(
            "agent-killswitch: specify at least one target "
            "(--claude, --codex, --cursor, --gemini, --antigravity) or --all",
            file=sys.stderr,
        )
        return 2
    home = hooks.resolve_home(args.home)
    results = hooks.uninstall_hooks(targets, home_override=home, dry_run=bool(args.dry_run))
    if not args.dry_run and any(r.changed for r in results):
        log_audit_event(
            "hooks_uninstall",
            {
                "actor": "owner",
                "targets": [r.target for r in results if r.changed],
                "home": str(home),
            },
        )
    return _print_hook_results(
        "uninstall-hooks",
        results,
        dry_run=bool(args.dry_run),
        as_json=bool(args.json),
        home=home,
    )


def _print_network_plan(plan: network.NetworkPlan, *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(plan.to_dict(), indent=2))
        return
    prefix = "[DRY-RUN] " if plan.dry_run and plan.action != "net-status" else ""
    if plan.action == "net-status":
        status_str = "ACTIVE (LLM API CUTOFF ENGAGED)" if plan.active else "INACTIVE"
        print(f"agent-killswitch net-status [{plan.platform}/{plan.backend}]: {status_str}")
        if plan.active_rules:
            print(f"  Active rules ({len(plan.active_rules)}): {', '.join(plan.active_rules[:8])}")
        return
    if not plan.ok:
        print(f"agent-killswitch {plan.action}: ERROR: {plan.error}", file=sys.stderr)
        return
    print(f"{prefix}agent-killswitch {plan.action} [{plan.platform}/{plan.backend}]: OK")
    if plan.action == "net-cut":
        print(
            f"  Blocked IPs: {len(plan.blocked_ipv4)} IPv4, {len(plan.blocked_ipv6)} IPv6 "
            f"across {len(plan.blocked_hosts)} host(s)"
        )
        print(f"  Anti-lockout preserved: loopback, SSH:22, DNS:53, {', '.join(plan.allowed_hosts)}")
        if plan.unresolved_hosts:
            print(f"  Unresolved hosts: {', '.join(plan.unresolved_hosts)}")
    for warning in plan.warnings:
        print(f"  Warning: {warning}")
    if plan.dry_run:
        if plan.ruleset:
            print("--- Planned Ruleset ---")
            print(plan.ruleset.rstrip())
        if plan.commands:
            print("--- Planned Commands ---")
            for cmd in plan.commands:
                print(f"  {' '.join(cmd)}")


def cmd_net_cut(args: argparse.Namespace) -> int:
    try:
        plan = network.net_cut(
            endpoints_file=args.endpoints_file,
            allow_hosts=args.allow_host,
            block_binaries=args.block_binaries,
            dry_run=bool(args.dry_run),
        )
    except (OSError, ValueError) as exc:
        print(f"agent-killswitch: net-cut invalid input: {exc}", file=sys.stderr)
        return 2
    _print_network_plan(plan, as_json=bool(args.json))
    if not plan.ok:
        return 1
    if not args.dry_run:
        log_audit_event(
            "net_cut",
            {
                "actor": ancestry.detect_vendor(),
                "platform": plan.platform,
                "backend": plan.backend,
                "blocked_ipv4": len(plan.blocked_ipv4),
                "blocked_ipv6": len(plan.blocked_ipv6),
            },
        )
    return 0


def cmd_net_restore(args: argparse.Namespace) -> int:
    if admin_actor("net-restore", owner_only=True) is None:
        return EXIT_REFUSED
    plan = network.net_restore(dry_run=bool(args.dry_run))
    _print_network_plan(plan, as_json=bool(args.json))
    if not plan.ok:
        return 1
    if not args.dry_run:
        log_audit_event("net_restore", {"actor": "owner", "platform": plan.platform, "backend": plan.backend})
    return 0


def cmd_net_status(args: argparse.Namespace) -> int:
    plan = network.net_status()
    _print_network_plan(plan, as_json=bool(args.json))
    return 0


def _print_freeze_result(res: dict[str, Any], *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(res, indent=2))
        return
    prefix = "[DRY-RUN] " if res.get("dry_run") else ""
    action = res["action"]
    matched = res.get("matched", [])
    if not res.get("supported", True):
        print(f"{prefix}agent-killswitch {action} [{res['platform']}]: {len(matched)} agent process(es) matched")
        print(f"  Note: {res.get('note', '')}")
        for cmd in res.get("safe_plan_commands", []):
            print(f"  {cmd}")
        return
    affected = res.get("affected", [])
    failed = res.get("failed", [])
    print(
        f"{prefix}agent-killswitch {action} [{res['platform']}/{res['signal']}]: "
        f"{len(affected)} process(es) handled, {len(failed)} failed"
    )
    for item in affected:
        print(f"  PID {item['pid']:<7} [{item['vendor']}] {item['name']} ({item['status']})")
    for item in failed:
        print(f"  PID {item['pid']:<7} [{item['vendor']}] FAILED: {item['error']}", file=sys.stderr)


def cmd_freeze(args: argparse.Namespace) -> int:
    try:
        res = network.freeze_or_thaw_agents(
            thaw=False,
            vendor_filter=args.vendor,
            dry_run=bool(args.dry_run),
        )
    except ValueError as exc:
        print(f"agent-killswitch: freeze invalid input: {exc}", file=sys.stderr)
        return 2
    _print_freeze_result(res, as_json=bool(args.json))
    if not args.dry_run and res.get("supported"):
        log_audit_event(
            "freeze",
            {
                "actor": ancestry.detect_vendor(),
                "vendor_filter": args.vendor,
                "count": len(res.get("affected", [])),
            },
        )
    return 0 if res.get("ok", True) else 1


def cmd_thaw(args: argparse.Namespace) -> int:
    if admin_actor("thaw", owner_only=True) is None:
        return EXIT_REFUSED
    try:
        res = network.freeze_or_thaw_agents(
            thaw=True,
            vendor_filter=args.vendor,
            dry_run=bool(args.dry_run),
        )
    except ValueError as exc:
        print(f"agent-killswitch: thaw invalid input: {exc}", file=sys.stderr)
        return 2
    _print_freeze_result(res, as_json=bool(args.json))
    if not args.dry_run and res.get("supported"):
        log_audit_event(
            "thaw",
            {
                "actor": "owner",
                "vendor_filter": args.vendor,
                "count": len(res.get("affected", [])),
            },
        )
    return 0 if res.get("ok", True) else 1


def cmd_harden(args: argparse.Namespace) -> int:
    explicit = _effective_state(args)
    target_path = Path(explicit) if explicit else Path(network.default_hardened_state_path())
    res = network.harden_state(target_path, dry_run=bool(args.dry_run))
    if args.json:
        print(json.dumps(res, indent=2))
    elif not res["ok"]:
        print(f"agent-killswitch harden: ERROR: {res['error']}", file=sys.stderr)
    else:
        prefix = "[DRY-RUN] " if args.dry_run else ""
        print(f"{prefix}agent-killswitch harden [{res['platform']}]: {res['state_file']}")
        for warning in res.get("warnings", []):
            print(f"  Warning: {warning}")
        for cmd in res["commands"]:
            print(f"  {' '.join(cmd)}")
        if args.dry_run and res.get("rollback_commands"):
            print("--- Rollback Commands ---")
            for cmd in res["rollback_commands"]:
                print(f"  {' '.join(cmd)}")
    if not res["ok"]:
        return 1
    if not args.dry_run:
        log_audit_event("harden", {"actor": ancestry.detect_vendor(), "state_file": str(target_path)})
    return 0


def cmd_cloud_sync(args: argparse.Namespace) -> int:
    path = state_path(_effective_state(args))
    try:
        res = cloud.sync_cloud_state(
            state_file=path,
            cloud_url=getattr(args, "cloud_url", None),
            license_key=getattr(args, "license_key", None),
            force=True,
        )
    except ValueError as exc:
        print(f"agent-killswitch cloud-sync: ERROR: {exc}", file=sys.stderr)
        return 2

    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
    elif not res["configured"]:
        print(f"agent-killswitch cloud-sync: ERROR: {res['error']}", file=sys.stderr)
    elif not res["ok"]:
        cached_note = " (falling back to cached remote state)" if res.get("from_cache") else ""
        print(
            f"agent-killswitch cloud-sync: OFFLINE/ERROR: {res['error']}{cached_note}",
            file=sys.stderr,
        )
    else:
        st = res.get("state") or {}
        panic_label = "ACTIVE (LATCHED LOCALLY)" if st.get("master_panic") else "CLEAR"
        print(f"agent-killswitch cloud-sync: OK ({res['cloud_url']})")
        print(f"  Master Panic:     {panic_label}")
        print(f"  Disabled Vendors: {', '.join(st.get('disabled_vendors') or []) or 'none'}")
        print(f"  Disabled Scopes:  {', '.join(st.get('disabled_scopes') or []) or 'none'}")

    if not res["configured"]:
        return 2
    if not res["ok"]:
        return 1
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    claimed = args.vendor if args.vendor and args.vendor.strip().lower() != "owner" else None
    hook_format = str(getattr(args, "hook_format", "none") or "none").strip().lower()
    cloud_url = getattr(args, "cloud_url", None)
    license_key = getattr(args, "license_key", None)
    cloud_fail_closed = bool(getattr(args, "cloud_fail_closed", False))
    try:
        allowed, reason = is_allowed(
            vendor=claimed,
            action=args.action or "any",
            target=args.target or "",
            state_file=state_path(_effective_state(args)),
            cloud_url=cloud_url,
            license_key=license_key,
            cloud_fail_closed=cloud_fail_closed,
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

    if hook_format != "none":
        print(format_hook_refusal(hook_format, reason))
        print(f"REFUSED BY KILLSWITCH: {reason}", file=sys.stderr)
        return EXIT_HOOK_BLOCK

    print(f"REFUSED BY KILLSWITCH: {reason}", file=sys.stderr)
    return EXIT_REFUSED


def cmd_serve(args: argparse.Namespace) -> int:
    from .web import serve_dashboard

    return serve_dashboard(host=args.host, port=args.port, state_override=_effective_state(args))


def cmd_mcp_serve(args: argparse.Namespace) -> int:
    from .mcp_server import serve_stdio

    return serve_stdio(state_override=_effective_state(args))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-killswitch",
        description="OS process-tree killswitch for autonomous AI coding agents.",
    )
    parser.add_argument("--state", help="Override state JSON path (default: ~/.agent-killswitch/state.json)")
    state_parent = argparse.ArgumentParser(add_help=False)
    state_parent.add_argument("--state", dest="sub_state", help="Override state JSON path")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser(
        "init",
        parents=[state_parent],
        help="Initialize baseline killswitch state file (owner-only)",
    )
    p_init.set_defaults(func=cmd_init)

    p_status = sub.add_parser(
        "status",
        parents=[state_parent],
        help="Show current killswitch state and detected caller",
    )
    p_status.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p_status.set_defaults(func=cmd_status)

    p_on = sub.add_parser("on", parents=[state_parent], help="Enable access for a vendor (owner-only)")
    p_on.add_argument("vendor", help="Vendor ID (e.g. claude, codex, cursor, antigravity)")
    p_on.add_argument("--reason", help="Audit log reason")
    p_on.set_defaults(func=lambda a: cmd_set_vendor(a, True))

    p_off = sub.add_parser("off", parents=[state_parent], help="Disable access for a vendor immediately")
    p_off.add_argument("vendor", help="Vendor ID")
    p_off.add_argument("--reason", help="Audit log reason")
    p_off.set_defaults(func=lambda a: cmd_set_vendor(a, False))

    p_s_on = sub.add_parser("scope-on", parents=[state_parent], help="Enable an action scope (owner-only)")
    p_s_on.add_argument("scope", help="Scope name (e.g. secrets, ssh, deploy, git_push)")
    p_s_on.set_defaults(func=lambda a: cmd_set_scope(a, True))

    p_s_off = sub.add_parser("scope-off", parents=[state_parent], help="Disable an action scope for all agents")
    p_s_off.add_argument("scope", help="Scope name")
    p_s_off.set_defaults(func=lambda a: cmd_set_scope(a, False))

    p_panic = sub.add_parser("panic", parents=[state_parent], help="MASTER RED BUTTON: block all AI agents immediately")
    p_panic.add_argument("--reason", help="Audit log reason")
    p_panic.add_argument("--network", action="store_true", help="Also apply OS-level LLM API network cutoff")
    p_panic.add_argument("--freeze", action="store_true", help="Also freeze running AI agent processes (SIGSTOP)")
    p_panic.add_argument("--endpoints-file", help="Optional custom endpoints file for --network")
    p_panic.add_argument("--allow-host", action="append", help="Extra host to keep allowed with --network")
    p_panic.add_argument("--block-binaries", action="append", help="Windows executable path(s) to block with --network")
    p_panic.add_argument("--vendor", help="Optional vendor filter when using --freeze")
    p_panic.add_argument("--dry-run", action="store_true", help="Preview panic/network/freeze actions without mutating")
    p_panic.set_defaults(func=cmd_panic)

    p_resume = sub.add_parser("resume", parents=[state_parent], help="Clear master panic (owner-only)")
    p_resume.add_argument("--reason", help="Audit log reason")
    p_resume.add_argument("--network", action="store_true", help="Also remove OS-level LLM API network cutoff")
    p_resume.add_argument("--thaw", action="store_true", help="Also resume frozen AI agent processes (SIGCONT)")
    p_resume.add_argument("--vendor", help="Optional vendor filter when using --thaw")
    p_resume.add_argument("--dry-run", action="store_true", help="Preview resume/restore/thaw actions without mutating")
    p_resume.set_defaults(func=cmd_resume)

    p_check = sub.add_parser(
        "check",
        parents=[state_parent],
        help="Gate check for hooks/scripts (exit 0 allowed, 3 refused; 2 in hook mode)",
    )
    p_check.add_argument("--vendor", help="Vendor hint when ancestry is unknown/owner (never overrides detected LLM)")
    p_check.add_argument(
        "--action",
        "--scope",
        dest="action",
        default="any",
        help="Action scope to check (e.g. ssh, deploy)",
    )
    p_check.add_argument("--target", default="", help="Optional target label for audit log")
    p_check.add_argument("--also-state", action="append", help="Additional state file(s) to enforce")
    p_check.add_argument(
        "--hook-format",
        choices=HOOK_FORMATS,
        default="none",
        help="Emit vendor-compatible blocking JSON on stdout and exit 2 on refusal",
    )
    p_check.add_argument("--cloud-url", help="Optional Integrity Cloud Control Plane URL (or INTEGRITY_CLOUD_URL)")
    p_check.add_argument("--license-key", help="Optional Integrity license/agent key (or INTEGRITY_LICENSE_KEY)")
    p_check.add_argument(
        "--cloud-fail-closed",
        action="store_true",
        help="Refuse actions if Cloud Control Plane cannot be reached",
    )
    p_check.add_argument(
        "--match-blocked",
        action="store_true",
        help="Invert exit code for OpenSSH `Match exec` (exit 0 when BLOCKED)",
    )
    p_check.add_argument("-v", "--verbose", action="store_true", help="Print ALLOWED line on pass")
    p_check.set_defaults(func=cmd_check)

    p_cs = sub.add_parser("cloud-sync", help="Sync killswitch policy & Master Panic from Integrity Cloud Control Plane")
    p_cs.add_argument("--cloud-url", help="Cloud Control Plane base URL (default: INTEGRITY_CLOUD_URL or official URL)")
    p_cs.add_argument("--license-key", help="License or agent sub-key (default: INTEGRITY_LICENSE_KEY)")
    p_cs.add_argument("--state", dest="sub_state", help="Override local state JSON path")
    p_cs.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p_cs.set_defaults(func=cmd_cloud_sync)

    p_serve = sub.add_parser("serve", parents=[state_parent], help="Run localhost web UI dashboard")
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8787, help="Bind port (default: 8787)")
    p_serve.set_defaults(func=cmd_serve)

    p_mcp = sub.add_parser("mcp-serve", help="Run zero-dependency tighten-only MCP server over stdio")
    p_mcp.add_argument("--state", dest="sub_state", help="Override state JSON path")
    p_mcp.set_defaults(func=cmd_mcp_serve)

    p_ih = sub.add_parser("install-hooks", help="Auto-install PreToolUse hooks for AI coding agents")
    p_ih.add_argument("--claude", action="store_true", help="Install hook into ~/.claude/settings.json")
    p_ih.add_argument("--codex", action="store_true", help="Install hook into ~/.codex/hooks.json")
    p_ih.add_argument("--cursor", action="store_true", help="Install hook into ~/.cursor/hooks.json")
    p_ih.add_argument("--gemini", action="store_true", help="Install hook into ~/.gemini/settings.json")
    p_ih.add_argument("--antigravity", action="store_true", help="Install hook into ~/.gemini/config/hooks.json")
    p_ih.add_argument("--all", action="store_true", help="Install hooks for all supported agents")
    p_ih.add_argument("--state", dest="sub_state", help="Embed custom state JSON path in hook command")
    p_ih.add_argument("--action", help="Optional action scope passed to `agent-killswitch check --action`")
    p_ih.add_argument("--home", help="Override home directory (for hermetic/testing installs)")
    p_ih.add_argument("--uninstall", action="store_true", help="Alias for `uninstall-hooks` (owner-only)")
    p_ih.add_argument("--dry-run", action="store_true", help="Preview changes without modifying config files")
    p_ih.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p_ih.set_defaults(func=cmd_install_hooks)

    p_uh = sub.add_parser("uninstall-hooks", help="Cleanly remove agent-killswitch hooks (owner-only)")
    p_uh.add_argument("--claude", action="store_true", help="Remove hook from ~/.claude/settings.json")
    p_uh.add_argument("--codex", action="store_true", help="Remove hook from ~/.codex/hooks.json")
    p_uh.add_argument("--cursor", action="store_true", help="Remove hook from ~/.cursor/hooks.json")
    p_uh.add_argument("--gemini", action="store_true", help="Remove hook from ~/.gemini/settings.json")
    p_uh.add_argument("--antigravity", action="store_true", help="Remove hook from ~/.gemini/config/hooks.json")
    p_uh.add_argument("--all", action="store_true", help="Remove hooks from all supported agents")
    p_uh.add_argument("--home", help="Override home directory (for hermetic/testing uninstalls)")
    p_uh.add_argument("--dry-run", action="store_true", help="Preview removals without modifying config files")
    p_uh.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p_uh.set_defaults(func=cmd_uninstall_hooks)

    p_nc = sub.add_parser("net-cut", help="OS-level outbound firewall cutoff for LLM API endpoints")
    p_nc.add_argument("--endpoints-file", help="Path to newline-delimited extra LLM hostnames/IPs to block")
    p_nc.add_argument("--allow-host", action="append", help="Hostname/IP to explicitly keep allowed (repeatable)")
    p_nc.add_argument(
        "--block-binaries",
        action="append",
        help="Windows executable path to block outbound (repeatable)",
    )
    p_nc.add_argument("--dry-run", action="store_true", help="Generate and print ruleset/commands without applying")
    p_nc.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p_nc.set_defaults(func=cmd_net_cut)

    p_nr = sub.add_parser("net-restore", help="Remove OS-level LLM API firewall cutoff (owner-only)")
    p_nr.add_argument("--dry-run", action="store_true", help="Preview restore commands without executing")
    p_nr.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p_nr.set_defaults(func=cmd_net_restore)

    p_ns = sub.add_parser("net-status", help="Read-only inspection of OS network cutoff rules (zero-write)")
    p_ns.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p_ns.set_defaults(func=cmd_net_status)

    p_fr = sub.add_parser("freeze", help="Freeze running AI agent processes (SIGSTOP on POSIX)")
    p_fr.add_argument("--vendor", help="Only freeze processes matching this vendor (e.g. claude, codex)")
    p_fr.add_argument("--dry-run", action="store_true", help="List matched agent processes without sending signals")
    p_fr.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p_fr.set_defaults(func=cmd_freeze)

    p_th = sub.add_parser("thaw", help="Resume frozen AI agent processes (SIGCONT on POSIX, owner-only)")
    p_th.add_argument("--vendor", help="Only resume processes matching this vendor")
    p_th.add_argument("--dry-run", action="store_true", help="List matched agent processes without sending signals")
    p_th.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p_th.set_defaults(func=cmd_thaw)

    p_bg = sub.add_parser("breakglass", help="Vendor-agnostic time-bounded Break-Glass (OFF by default)")
    bg_sub = p_bg.add_subparsers(dest="bg_cmd", required=True)
    bg_on = bg_sub.add_parser("on", parents=[state_parent], help="Enable the Break-Glass feature (owner-only)")
    bg_on.set_defaults(func=cmd_breakglass)
    bg_off = bg_sub.add_parser("off", parents=[state_parent], help="Disable Break-Glass and clear all grants")
    bg_off.set_defaults(func=cmd_breakglass)
    bg_gr = bg_sub.add_parser("grant", parents=[state_parent], help="Grant one vendor temporary access (owner-only)")
    bg_gr.add_argument("vendor")
    bg_gr.add_argument("--ttl", type=int, required=True, help="Minutes (1..max_ttl_min, default max 120)")
    bg_gr.add_argument("--reason", required=True)
    bg_gr.add_argument("--scope", action="append", help="Narrow to an action scope (repeatable)")
    bg_gr.set_defaults(func=cmd_breakglass)
    bg_rv = bg_sub.add_parser("revoke", parents=[state_parent], help="Revoke a vendor grant or --all")
    bg_rv.add_argument("vendor", nargs="?")
    bg_rv.add_argument("--all", action="store_true")
    bg_rv.set_defaults(func=cmd_breakglass)
    bg_st = bg_sub.add_parser("status", parents=[state_parent], help="Show Break-Glass state")
    bg_st.add_argument("--json", action="store_true")
    bg_st.set_defaults(func=cmd_breakglass)

    p_hd = sub.add_parser("harden", help="Harden OS-level ACLs on state directory & state.json (read-only for agents)")
    p_hd.add_argument("--state", dest="sub_state", help="Override state JSON path to harden")
    p_hd.add_argument("--dry-run", action="store_true", help="Print hardening and rollback commands without executing")
    p_hd.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    p_hd.set_defaults(func=cmd_harden)

    return parser


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw or (len(raw) == 2 and raw[0] == "--state"):
        raw = [*raw, "status"]
    parser = build_parser()
    args = parser.parse_args(raw)
    return int(args.func(args))
