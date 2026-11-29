"""1-command hook auto-installer and uninstaller for AI coding agents.

Supports Claude Code, Codex CLI, Cursor, and Antigravity / Gemini CLI using
Python 3.10+ stdlib only. Creates timestamped `.bak` backups before modifying
any existing configuration, preserves unrelated user settings and hooks, and is
idempotent on re-run.
"""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SUPPORTED_TARGETS: tuple[str, ...] = ("claude", "codex", "cursor", "antigravity")

_KILLSWITCH_CMD_RE = re.compile(
    r"(?:^|[\s\"'/\\])agent-killswitch(?:\.exe)?(?:\s|$).*\bcheck\b",
    re.IGNORECASE,
)
_SAFE_ACTION_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")

_TARGET_SPECS: dict[str, dict[str, str]] = {
    "claude": {
        "title": "Claude Code",
        "rel_path": ".claude/settings.json",
        "matcher": "Bash|Write|Edit",
        "mode": "pretool",
    },
    "antigravity": {
        "title": "Antigravity / Gemini CLI",
        "rel_path": ".gemini/settings.json",
        "matcher": "*",
        "mode": "pretool",
    },
    "cursor": {
        "title": "Cursor",
        "rel_path": ".cursor/hooks.json",
        "matcher": "Shell|Write|Edit",
        "mode": "cursor",
    },
    "codex": {
        "title": "Codex CLI",
        "rel_path": ".codex/hooks.json",
        "matcher": "Bash|Write|Edit",
        "mode": "pretool",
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


def build_hook_command(state_override: str | Path | None = None, action: str | None = None) -> str:
    """Builds the cross-platform shell command invoked by agent hooks."""
    parts = ["agent-killswitch"]
    if state_override is not None and str(state_override).strip():
        raw_state = str(state_override).strip()
        if any(ch in raw_state for ch in ("\r", "\n", '"')):
            raise ValueError("State path cannot contain newlines or double quotes")
        parts.extend(["--state", f'"{raw_state}"'])
    parts.append("check")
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
    raw = path.read_text(encoding="utf-8")
    if not raw.strip():
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("Configuration root must be a JSON object")
    return parsed


def _patch_pretool_install(
    data: dict[str, Any],
    *,
    matcher: str,
    command: str,
) -> tuple[dict[str, Any], str]:
    """Idempotently installs or updates a `hooks.PreToolUse` entry."""
    updated = copy.deepcopy(data)
    hooks = updated.get("hooks")
    if hooks is None:
        hooks = {}
        updated["hooks"] = hooks
    if not isinstance(hooks, dict):
        raise ValueError("'hooks' field must be a JSON object")

    pretool = hooks.get("PreToolUse")
    if pretool is None:
        pretool = []
        hooks["PreToolUse"] = pretool
    if not isinstance(pretool, list):
        raise ValueError("'hooks.PreToolUse' field must be a JSON array")

    found_any = False
    changed = False
    for group in pretool:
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

    if found_any:
        return updated, ("updated" if changed else "unchanged")

    pretool.append(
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


def _patch_pretool_uninstall(data: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Removes only agent-killswitch entries from `hooks.PreToolUse`."""
    updated = copy.deepcopy(data)
    hooks = updated.get("hooks")
    if not isinstance(hooks, dict):
        return updated, False

    pretool = hooks.get("PreToolUse")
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
        hooks["PreToolUse"] = new_pretool
    else:
        hooks.pop("PreToolUse", None)
    if not hooks:
        updated.pop("hooks", None)
    return updated, True


def _patch_cursor_install(
    data: dict[str, Any],
    *,
    matcher: str,
    command: str,
) -> tuple[dict[str, Any], str]:
    """Idempotently installs Cursor `beforeShellExecution` and `PreToolUse` hooks."""
    updated = copy.deepcopy(data)
    if "version" not in updated:
        updated["version"] = 1

    hooks = updated.get("hooks")
    if hooks is None:
        hooks = {}
        updated["hooks"] = hooks
    if not isinstance(hooks, dict):
        raise ValueError("'hooks' field must be a JSON object")

    before_shell = hooks.get("beforeShellExecution")
    if before_shell is None:
        before_shell = []
        hooks["beforeShellExecution"] = before_shell
    if not isinstance(before_shell, list):
        raise ValueError("'hooks.beforeShellExecution' field must be a JSON array")

    shell_found = False
    shell_changed = False
    for item in before_shell:
        if isinstance(item, dict) and is_killswitch_command(item.get("command")):
            shell_found = True
            if item.get("command") != command:
                item["command"] = command
                shell_changed = True
    if not shell_found:
        before_shell.append({"command": command})
        shell_changed = True

    updated, pretool_status = _patch_pretool_install(updated, matcher=matcher, command=command)
    if not shell_changed and pretool_status == "unchanged":
        return updated, "unchanged"
    if not shell_found or pretool_status == "installed":
        return updated, "installed"
    return updated, "updated"


def _patch_cursor_uninstall(data: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Removes only agent-killswitch entries from Cursor `hooks.json`."""
    updated = copy.deepcopy(data)
    removed = False

    hooks = updated.get("hooks")
    if isinstance(hooks, dict) and isinstance(hooks.get("beforeShellExecution"), list):
        orig = hooks["beforeShellExecution"]
        kept = [
            item
            for item in orig
            if not (isinstance(item, dict) and is_killswitch_command(item.get("command")))
        ]
        if len(kept) != len(orig):
            removed = True
            if kept:
                hooks["beforeShellExecution"] = kept
            else:
                hooks.pop("beforeShellExecution", None)

    updated, pretool_removed = _patch_pretool_uninstall(updated)
    removed = removed or pretool_removed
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
    spec = _TARGET_SPECS[key]
    cfg_path = target_config_path(key, home_override)
    command = build_hook_command(state_override=state_override, action=action)

    existed = cfg_path.exists()
    try:
        current = _load_json_dict(cfg_path) if existed else {}
        if spec["mode"] == "cursor":
            patched, status = _patch_cursor_install(current, matcher=spec["matcher"], command=command)
        else:
            patched, status = _patch_pretool_install(current, matcher=spec["matcher"], command=command)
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
        if spec["mode"] == "cursor":
            patched, removed = _patch_cursor_uninstall(current)
        else:
            patched, removed = _patch_pretool_uninstall(current)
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
