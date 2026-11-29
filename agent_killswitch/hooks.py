"""1-command hook auto-installer and uninstaller for AI coding agents.

Supports Claude Code, Codex CLI, Cursor, Gemini CLI, and Antigravity using
Python 3.10+ stdlib only. Reads UTF-8/UTF-8-BOM JSON cleanly, resolves the
executable dynamically, embeds `--hook-format <vendor>` (exit 2 + JSON stdout)
and explicit `--state` when provided or hardened, creates timestamped `.bak`
backups before modifying existing configuration, preserves unrelated user
settings and hooks, and is idempotent on re-run.
"""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import sys
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SUPPORTED_TARGETS: tuple[str, ...] = ("claude", "codex", "cursor", "gemini", "antigravity")

_KILLSWITCH_CMD_RE = re.compile(
    r"(?:(?:^|[\s\"'/\\])agent-killswitch(?:\.exe)?|(?:-m\s+agent_killswitch))(?:\s|$).*\bcheck\b",
    re.IGNORECASE,
)
_SAFE_ACTION_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")

_TARGET_SPECS: dict[str, dict[str, str]] = {
    "claude": {
        "title": "Claude Code",
        "rel_path": ".claude/settings.json",
        "event_key": "PreToolUse",
        "matcher": ".*",
        "mode": "event_group",
    },
    "codex": {
        "title": "Codex CLI",
        "rel_path": ".codex/hooks.json",
        "event_key": "PreToolUse",
        "matcher": ".*",
        "mode": "event_group",
    },
    "gemini": {
        "title": "Gemini CLI",
        "rel_path": ".gemini/settings.json",
        "event_key": "BeforeTool",
        "matcher": ".*",
        "mode": "event_group",
    },
    "antigravity": {
        "title": "Antigravity",
        "rel_path": ".gemini/config/hooks.json",
        "event_key": "PreToolUse",
        "matcher": ".*",
        "mode": "antigravity",
    },
    "cursor": {
        "title": "Cursor",
        "rel_path": ".cursor/hooks.json",
        "matcher": ".*",
        "mode": "cursor",
    },
}


@dataclass(frozen=True)
class HookResult:
    """Structured outcome for installing or uninstalling hooks for one client."""

    target: str
    title: str
    path: str
    status: str
    changed: bool
    backup: str | None = None
    command: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def resolve_home(home_override: str | Path | None = None) -> Path:
    """Resolves user home directory, honoring `--home` and `HOME` cross-platform."""
    if home_override is not None and str(home_override).strip():
        return Path(home_override).expanduser().resolve()
    env_home = os.environ.get("HOME", "").strip()
    if env_home:
        return Path(env_home).expanduser().resolve()
    return Path.home().resolve()


def target_config_path(target: str, home_override: str | Path | None = None) -> Path:
    """Returns the resolved configuration file path for a given agent target."""
    key = target.lower().strip()
    if key not in _TARGET_SPECS:
        raise ValueError(f"Unsupported hook target {target!r}; expected one of {', '.join(SUPPORTED_TARGETS)}")
    return resolve_home(home_override) / _TARGET_SPECS[key]["rel_path"]


def default_hardened_state_file() -> Path:
    """Returns the default OS system-owned hardened state path."""
    if os.name == "nt":
        return Path(r"C:\ProgramData\agent-killswitch\state.json")
    return Path("/etc/agent-killswitch/state.json")


def resolve_executable() -> str:
    """Uses `agent-killswitch` only when on PATH; otherwise falls back to `sys.executable -m agent_killswitch`."""
    if shutil.which("agent-killswitch"):
        return "agent-killswitch"
    return f'"{sys.executable}" -m agent_killswitch'


def build_hook_command(
    vendor: str = "none",
    state_path: str | Path | None = None,
    *,
    state_override: str | Path | None = None,
    action: str | None = None,
    executable: str | None = None,
) -> str:
    """Builds the cross-platform shell command invoked by AI client hooks.

    Always passes `--hook-format <vendor>` for supported vendors so refusals exit
    with code `2` and emit vendor-compatible JSON on stdout. Explicitly embeds
    `--state "<path>"` whenever `state_path` is provided or a system hardened
    state file exists so `AGENT_KILLSWITCH_STATE` cannot bypass enforcement.
    """
    clean_vendor = vendor.strip().lower() if vendor else "none"
    if clean_vendor != "none" and clean_vendor not in _TARGET_SPECS:
        raise ValueError(f"Unsupported hook vendor {vendor!r}; expected one of {', '.join(SUPPORTED_TARGETS)}")

    effective_state = state_override if state_override is not None else state_path
    if effective_state is None:
        hardened = default_hardened_state_file()
        if hardened.is_file():
            effective_state = hardened

    exe = executable if executable is not None else resolve_executable()
    parts = [exe]
    if effective_state is not None and str(effective_state).strip():
        raw_state = str(effective_state).strip()
        if any(ch in raw_state for ch in ("\r", "\n", '"')):
            raise ValueError("State path cannot contain newlines or double quotes")
        parts.extend(["--state", f'"{raw_state}"'])

    parts.append("check")
    if clean_vendor != "none":
        parts.extend(["--hook-format", clean_vendor])
    if action is not None and action.strip() and action.strip().lower() != "any":
        clean_action = action.strip().lower()
        if not _SAFE_ACTION_RE.fullmatch(clean_action):
            raise ValueError(f"Invalid action scope {action!r}")
        parts.extend(["--action", clean_action])
    return " ".join(parts)


def is_killswitch_command(cmd: Any) -> bool:
    """Returns True if a hook command string invokes `agent-killswitch ... check`."""
    return isinstance(cmd, str) and bool(_KILLSWITCH_CMD_RE.search(cmd))


def _create_backup(path: Path) -> Path:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    candidate = path.with_name(f"{path.name}.{ts}.bak")
    counter = 1
    while candidate.exists():
        candidate = path.with_name(f"{path.name}.{ts}.{counter}.bak")
        counter += 1
    shutil.copy2(path, candidate)
    return candidate


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _load_json_dict(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8-sig")
    if not raw.strip():
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("Configuration root must be a JSON object")
    return parsed


def _patch_event_group_install(
    data: dict[str, Any],
    *,
    event_key: str,
    matcher: str,
    command: str,
) -> tuple[dict[str, Any], str]:
    """Idempotently installs or updates a `hooks.<event_key>` entry (e.g. PreToolUse / BeforeTool)."""
    updated = copy.deepcopy(data)
    hooks = updated.get("hooks")
    if hooks is None:
        hooks = {}
        updated["hooks"] = hooks
    if not isinstance(hooks, dict):
        raise ValueError("'hooks' field must be a JSON object")

    entries = hooks.get(event_key)
    if entries is None:
        entries = []
        hooks[event_key] = entries
    if not isinstance(entries, list):
        raise ValueError(f"'hooks.{event_key}' field must be a JSON array")

    found_any = False
    changed = False
    for group in entries:
        if not isinstance(group, dict):
            continue
        inner = group.get("hooks")
        if not isinstance(inner, list):
            continue
        for item in inner:
            if isinstance(item, dict) and is_killswitch_command(item.get("command")):
                found_any = True
                if item.get("command") != command:
                    item["command"] = command
                    changed = True
                if len(inner) == 1 and group.get("matcher") != matcher:
                    group["matcher"] = matcher
                    changed = True

    if found_any:
        return updated, ("updated" if changed else "unchanged")

    entries.append(
        {
            "matcher": matcher,
            "hooks": [
                {
                    "type": "command",
                    "command": command,
                }
            ],
        }
    )
    return updated, "installed"


def _patch_event_group_uninstall(
    data: dict[str, Any],
    *,
    event_key: str,
) -> tuple[dict[str, Any], bool]:
    """Removes only agent-killswitch entries from `hooks.<event_key>`."""
    updated = copy.deepcopy(data)
    hooks = updated.get("hooks")
    if not isinstance(hooks, dict):
        return updated, False

    entries = hooks.get(event_key)
    if not isinstance(entries, list):
        return updated, False

    removed = False
    new_entries: list[Any] = []
    for group in entries:
        if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
            new_entries.append(group)
            continue
        inner = group["hooks"]
        kept = [
            item
            for item in inner
            if not (isinstance(item, dict) and is_killswitch_command(item.get("command")))
        ]
        if len(kept) != len(inner):
            removed = True
            if kept:
                group["hooks"] = kept
                new_entries.append(group)
        else:
            new_entries.append(group)

    if not removed:
        return updated, False

    if new_entries:
        hooks[event_key] = new_entries
    else:
        hooks.pop(event_key, None)
    if not hooks:
        updated.pop("hooks", None)
    return updated, True


def _patch_antigravity_install(
    data: dict[str, Any],
    *,
    matcher: str,
    command: str,
) -> tuple[dict[str, Any], str]:
    """Idempotently installs top-level `"agent-killswitch": {"PreToolUse": [...]}` in Antigravity hooks.json."""
    updated = copy.deepcopy(data)
    desired_pack = {
        "PreToolUse": [
            {
                "matcher": matcher,
                "hooks": [
                    {
                        "type": "command",
                        "command": command,
                    }
                ],
            }
        ]
    }
    existing = updated.get("agent-killswitch")
    if existing is None:
        updated["agent-killswitch"] = desired_pack
        return updated, "installed"
    if not isinstance(existing, dict):
        raise ValueError("'agent-killswitch' entry in Antigravity hooks.json must be a JSON object")
    if existing == desired_pack:
        return updated, "unchanged"
    # Preserve unrelated events under agent-killswitch if any, updating PreToolUse in place.
    pretool = existing.get("PreToolUse")
    if pretool is None:
        existing["PreToolUse"] = desired_pack["PreToolUse"]
        return updated, "updated"
    if not isinstance(pretool, list):
        raise ValueError("'agent-killswitch.PreToolUse' must be a JSON array")

    found_any = False
    changed = False
    for group in pretool:
        if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
            continue
        inner = group["hooks"]
        for item in inner:
            if isinstance(item, dict) and is_killswitch_command(item.get("command")):
                found_any = True
                if item.get("command") != command:
                    item["command"] = command
                    changed = True
                if len(inner) == 1 and group.get("matcher") != matcher:
                    group["matcher"] = matcher
                    changed = True
    if not found_any:
        pretool.append(desired_pack["PreToolUse"][0])
        changed = True
    return updated, ("updated" if changed else "unchanged")


def _patch_antigravity_uninstall(data: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Removes only the `"agent-killswitch"` top-level hook pack from Antigravity hooks.json."""
    updated = copy.deepcopy(data)
    pack = updated.get("agent-killswitch")
    if not isinstance(pack, dict):
        return updated, False
    pretool = pack.get("PreToolUse")
    if not isinstance(pretool, list):
        return updated, False

    removed = False
    new_pretool: list[Any] = []
    for group in pretool:
        if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
            new_pretool.append(group)
            continue
        inner = group["hooks"]
        kept = [
            item
            for item in inner
            if not (isinstance(item, dict) and is_killswitch_command(item.get("command")))
        ]
        if len(kept) != len(inner):
            removed = True
            if kept:
                group["hooks"] = kept
                new_pretool.append(group)
        else:
            new_pretool.append(group)

    if not removed:
        return updated, False
    if new_pretool:
        pack["PreToolUse"] = new_pretool
    else:
        pack.pop("PreToolUse", None)
    if not pack:
        updated.pop("agent-killswitch", None)
    return updated, True


def _upsert_cursor_hook_list(
    hooks: dict[str, Any],
    key: str,
    *,
    command: str,
    matcher: str | None = None,
) -> tuple[bool, bool]:
    """Upserts a Cursor hook item with `failClosed: true` into `hooks[key]`.

    Returns `(found_existing, changed)`.
    """
    entries = hooks.get(key)
    if entries is None:
        entries = []
        hooks[key] = entries
    if not isinstance(entries, list):
        raise ValueError(f"'hooks.{key}' field must be a JSON array")

    found = False
    changed = False
    for item in entries:
        if isinstance(item, dict) and is_killswitch_command(item.get("command")):
            found = True
            if item.get("command") != command:
                item["command"] = command
                changed = True
            if item.get("failClosed") is not True:
                item["failClosed"] = True
                changed = True
            if matcher is not None and item.get("matcher") != matcher:
                item["matcher"] = matcher
                changed = True
    if not found:
        new_entry: dict[str, Any] = {"command": command, "failClosed": True}
        if matcher is not None:
            new_entry = {"matcher": matcher, "command": command, "failClosed": True}
        entries.append(new_entry)
        changed = True
    return found, changed


def _patch_cursor_install(
    data: dict[str, Any],
    *,
    matcher: str,
    command: str,
) -> tuple[dict[str, Any], str]:
    """Idempotently installs Cursor camelCase hooks with `failClosed: true`.

    Configures `hooks.preToolUse`, `hooks.beforeShellExecution`, and
    `hooks.beforeMCPExecution` (and cleans up legacy v0.2 PascalCase `PreToolUse`).
    """
    updated = copy.deepcopy(data)
    if "version" not in updated:
        updated["version"] = 1

    hooks = updated.get("hooks")
    if hooks is None:
        hooks = {}
        updated["hooks"] = hooks
    if not isinstance(hooks, dict):
        raise ValueError("'hooks' field must be a JSON object")

    # Migrate away from legacy v0.2 PascalCase PreToolUse if present
    updated, legacy_removed = _patch_event_group_uninstall(updated, event_key="PreToolUse")
    if "hooks" not in updated:
        updated["hooks"] = {}
    hooks = updated["hooks"]

    f1, c1 = _upsert_cursor_hook_list(hooks, "preToolUse", command=command, matcher=matcher)
    f2, c2 = _upsert_cursor_hook_list(hooks, "beforeShellExecution", command=command)
    f3, c3 = _upsert_cursor_hook_list(hooks, "beforeMCPExecution", command=command)

    any_changed = c1 or c2 or c3 or legacy_removed
    if not any_changed:
        return updated, "unchanged"
    if not (f1 and f2 and f3) and not (f1 or f2 or f3):
        return updated, "installed"
    return updated, "updated"


def _patch_cursor_uninstall(data: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Removes only agent-killswitch entries from Cursor `hooks.json`."""
    updated = copy.deepcopy(data)
    removed = False

    hooks = updated.get("hooks")
    if isinstance(hooks, dict):
        for key in ("preToolUse", "beforeShellExecution", "beforeMCPExecution"):
            orig = hooks.get(key)
            if not isinstance(orig, list):
                continue
            kept = [
                item
                for item in orig
                if not (isinstance(item, dict) and is_killswitch_command(item.get("command")))
            ]
            if len(kept) != len(orig):
                removed = True
                if kept:
                    hooks[key] = kept
                else:
                    hooks.pop(key, None)

    updated, legacy_removed = _patch_event_group_uninstall(updated, event_key="PreToolUse")
    removed = removed or legacy_removed
    if removed and isinstance(updated.get("hooks"), dict) and not updated["hooks"]:
        updated.pop("hooks", None)
    return updated, removed


def install_target_hook(
    target: str,
    *,
    home_override: str | Path | None = None,
    state_override: str | Path | None = None,
    action: str | None = None,
    dry_run: bool = False,
) -> HookResult:
    """Installs or updates the agent-killswitch hook for a single client target."""
    key = target.lower().strip()
    if key not in _TARGET_SPECS:
        raise ValueError(f"Unsupported hook target {target!r}; expected one of {', '.join(SUPPORTED_TARGETS)}")
    spec = _TARGET_SPECS[key]
    cfg_path = target_config_path(key, home_override)
    command = build_hook_command(vendor=key, state_path=state_override, action=action)

    existed = cfg_path.exists()
    try:
        current = _load_json_dict(cfg_path) if existed else {}
        mode = spec["mode"]
        if mode == "cursor":
            patched, status = _patch_cursor_install(current, matcher=spec["matcher"], command=command)
        elif mode == "antigravity":
            patched, status = _patch_antigravity_install(current, matcher=spec["matcher"], command=command)
        else:
            patched, status = _patch_event_group_install(
                current,
                event_key=spec["event_key"],
                matcher=spec["matcher"],
                command=command,
            )
    except (OSError, ValueError) as exc:
        return HookResult(
            target=key,
            title=spec["title"],
            path=str(cfg_path),
            status="error",
            changed=False,
            command=command,
            error=str(exc),
        )

    if status == "unchanged":
        return HookResult(
            target=key,
            title=spec["title"],
            path=str(cfg_path),
            status="unchanged",
            changed=False,
            command=command,
        )

    if dry_run:
        dry_status = {"installed": "would_install", "updated": "would_update"}.get(status, f"would_{status}")
        return HookResult(
            target=key,
            title=spec["title"],
            path=str(cfg_path),
            status=dry_status,
            changed=True,
            command=command,
        )

    backup_str: str | None = None
    try:
        if existed:
            backup_str = str(_create_backup(cfg_path))
        _atomic_write_json(cfg_path, patched)
    except OSError as exc:
        return HookResult(
            target=key,
            title=spec["title"],
            path=str(cfg_path),
            status="error",
            changed=False,
            backup=backup_str,
            command=command,
            error=str(exc),
        )

    return HookResult(
        target=key,
        title=spec["title"],
        path=str(cfg_path),
        status=status,
        changed=True,
        backup=backup_str,
        command=command,
    )


def uninstall_target_hook(
    target: str,
    *,
    home_override: str | Path | None = None,
    dry_run: bool = False,
) -> HookResult:
    """Cleanly removes only agent-killswitch hook entries for a single client target."""
    key = target.lower().strip()
    if key not in _TARGET_SPECS:
        raise ValueError(f"Unsupported hook target {target!r}; expected one of {', '.join(SUPPORTED_TARGETS)}")
    spec = _TARGET_SPECS[key]
    cfg_path = target_config_path(key, home_override)

    if not cfg_path.exists():
        return HookResult(
            target=key,
            title=spec["title"],
            path=str(cfg_path),
            status="missing",
            changed=False,
        )

    try:
        current = _load_json_dict(cfg_path)
        mode = spec["mode"]
        if mode == "cursor":
            patched, removed = _patch_cursor_uninstall(current)
        elif mode == "antigravity":
            patched, removed = _patch_antigravity_uninstall(current)
        else:
            patched, removed = _patch_event_group_uninstall(current, event_key=spec["event_key"])
    except (OSError, ValueError) as exc:
        return HookResult(
            target=key,
            title=spec["title"],
            path=str(cfg_path),
            status="error",
            changed=False,
            error=str(exc),
        )

    if not removed:
        return HookResult(
            target=key,
            title=spec["title"],
            path=str(cfg_path),
            status="unchanged",
            changed=False,
        )

    if dry_run:
        return HookResult(
            target=key,
            title=spec["title"],
            path=str(cfg_path),
            status="would_uninstall",
            changed=True,
        )

    backup_str: str | None = None
    try:
        backup_str = str(_create_backup(cfg_path))
        _atomic_write_json(cfg_path, patched)
    except OSError as exc:
        return HookResult(
            target=key,
            title=spec["title"],
            path=str(cfg_path),
            status="error",
            changed=False,
            backup=backup_str,
            error=str(exc),
        )

    return HookResult(
        target=key,
        title=spec["title"],
        path=str(cfg_path),
        status="uninstalled",
        changed=True,
        backup=backup_str,
    )


def select_targets(
    *,
    claude: bool = False,
    codex: bool = False,
    cursor: bool = False,
    gemini: bool = False,
    antigravity: bool = False,
    all_targets: bool = False,
) -> list[str]:
    """Resolves selected client targets from CLI flags."""
    if all_targets:
        return list(SUPPORTED_TARGETS)
    selected: list[str] = []
    if claude:
        selected.append("claude")
    if codex:
        selected.append("codex")
    if cursor:
        selected.append("cursor")
    if gemini:
        selected.append("gemini")
    if antigravity:
        selected.append("antigravity")
    return selected


def install_hooks(
    targets: list[str],
    *,
    home_override: str | Path | None = None,
    state_override: str | Path | None = None,
    action: str | None = None,
    dry_run: bool = False,
) -> list[HookResult]:
    """Installs hooks across all selected client targets."""
    return [
        install_target_hook(
            target,
            home_override=home_override,
            state_override=state_override,
            action=action,
            dry_run=dry_run,
        )
        for target in targets
    ]


def uninstall_hooks(
    targets: list[str],
    *,
    home_override: str | Path | None = None,
    dry_run: bool = False,
) -> list[HookResult]:
    """Uninstalls hooks across all selected client targets."""
    return [
        uninstall_target_hook(
            target,
            home_override=home_override,
            dry_run=dry_run,
        )
        for target in targets
    ]
