#!/usr/bin/env python3
"""Self-contained zero-network AI agent killswitch gate (<20 KB, stdlib only).

Designed to run cleanly in isolated single-file environments (including Agensi).
Exit codes: 0 allowed / ok, 2 invalid usage, 3 refused by killswitch.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

if os.name == "nt":
    import ctypes.wintypes

SCHEMA = "agent-killswitch/v1"
EXIT_ALLOWED = 0
EXIT_REFUSED = 3
VENDOR_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")

DEFAULT_HOME = Path.home() / ".agent-killswitch"
DEFAULT_STATE = DEFAULT_HOME / "state.json"
DEFAULT_LOG = DEFAULT_HOME / "audit.jsonl"

KNOWN_VENDORS = (
    "claude",
    "codex",
    "cursor",
    "antigravity",
    "copilot",
    "aider",
    "cline",
    "windsurf",
    "grok",
    "gemini",
)

LLM_MARKERS = (
    ("antigravity", ("antigravity", "language_server")),
    ("claude", ("claude",)),
    ("codex", ("codex",)),
    ("cursor", ("cursor",)),
    ("windsurf", ("windsurf",)),
    ("copilot", ("copilot",)),
    ("aider", ("aider",)),
    ("cline", ("cline",)),
    ("grok", ("grok",)),
    ("gemini", ("gemini",)),
)

DEFAULT_SCOPES = {"secrets": True, "ssh": True, "deploy": True, "git_push": True, "db_write": True}
WIN_SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe"}
WIN_UI = {"explorer.exe", "windowsterminal.exe", "mintty.exe", "alacritty.exe", "wezterm-gui.exe"}
WIN_SERVICES = {"svchost.exe", "services.exe", "taskhostw.exe"}
WIN_NEUTRAL = WIN_SHELLS | WIN_UI | WIN_SERVICES | {
    "bash.exe",
    "sh.exe",
    "python.exe",
    "py.exe",
    "conhost.exe",
    "openconsole.exe",
    "git-bash.exe",
    "wininit.exe",
    "winlogon.exe",
    "userinit.exe",
    "sihost.exe",
}
POSIX_SHELLS = {"bash", "sh", "dash", "zsh", "fish", "ksh"}
POSIX_SSH_DAEMONS = {"sshd", "sshd-session"}
POSIX_TERMS = {
    "login",
    "agetty",
    "terminal",
    "iterm2",
    "gnome-terminal-server",
    "konsole",
    "xterm",
    "alacritty",
    "kitty",
    "wezterm-gui",
    "ghostty",
    "warp",
}
POSIX_ROOTS = {"systemd", "init", "launchd"}
POSIX_NEUTRAL = POSIX_SHELLS | POSIX_TERMS | POSIX_ROOTS | {"sudo", "su", "python"}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def state_path(override: str | None = None) -> Path:
    if override:
        return Path(override)
    env = os.environ.get("AGENT_KILLSWITCH_STATE")
    return Path(env) if env else DEFAULT_STATE


def log_path() -> Path:
    env = os.environ.get("AGENT_KILLSWITCH_LOG")
    return Path(env) if env else DEFAULT_LOG


def _windows_ancestors() -> list[str]:
    if os.name != "nt":
        return []
    try:
        class _PE32(ctypes.Structure):
            _fields_ = [
                ("dwSize", ctypes.wintypes.DWORD),
                ("cntUsage", ctypes.wintypes.DWORD),
                ("th32ProcessID", ctypes.wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.POINTER(ctypes.wintypes.ULONG)),
                ("th32ModuleID", ctypes.wintypes.DWORD),
                ("cntThreads", ctypes.wintypes.DWORD),
                ("th32ParentProcessID", ctypes.wintypes.DWORD),
                ("pcPriClassBase", ctypes.wintypes.LONG),
                ("dwFlags", ctypes.wintypes.DWORD),
                ("szExeFile", ctypes.c_char * 260),
            ]

        snap = ctypes.windll.kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
        if snap == -1:
            return []
        pe = _PE32()
        pe.dwSize = ctypes.sizeof(_PE32)
        procs: dict[int, tuple[int, str]] = {}
        try:
            if ctypes.windll.kernel32.Process32First(snap, ctypes.byref(pe)):
                while True:
                    procs[pe.th32ProcessID] = (
                        pe.th32ParentProcessID,
                        pe.szExeFile.decode("ansi", errors="ignore").lower(),
                    )
                    if not ctypes.windll.kernel32.Process32Next(snap, ctypes.byref(pe)):
                        break
        finally:
            ctypes.windll.kernel32.CloseHandle(snap)
        out: list[str] = []
        pid = os.getpid()
        seen: set[int] = set()
        while pid in procs and pid != 0 and pid not in seen:
            seen.add(pid)
            ppid, name = procs[pid]
            out.append(name)
            pid = ppid
        return out
    except (OSError, AttributeError, ValueError):
        return []


def _posix_ancestors() -> list[str]:
    try:
        proc = subprocess.run(
            ["/bin/ps", "-axo", "pid=,ppid=,comm="],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            stdin=subprocess.DEVNULL,
        )
        if proc.returncode != 0:
            return []
    except (OSError, subprocess.SubprocessError):
        return []
    table: dict[int, tuple[int, str]] = {}
    for line in proc.stdout.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
            table[int(parts[0])] = (int(parts[1]), parts[2].strip())
    out: list[str] = []
    pid = os.getpid()
    seen: set[int] = set()
    while pid in table and pid not in seen and len(out) < 64:
        seen.add(pid)
        ppid, comm = table[pid]
        base = os.path.basename(comm.rstrip("/")).lstrip("-").lower()
        out.append("python" if re.fullmatch(r"python[0-9.]*", base) else base)
        if pid == 1:
            break
        pid = ppid
    return out


def _stdin_is_tty() -> bool:
    try:
        return bool(sys.stdin and sys.stdin.isatty())
    except (OSError, ValueError):
        return False


def detect_caller(
    ancestors: list[str] | None = None,
    env: dict[str, str] | None = None,
    is_tty: bool | None = None,
) -> tuple[str, list[str]]:
    active_env = os.environ if env is None else env
    if ancestors is None:
        ancestors = _windows_ancestors() if os.name == "nt" else _posix_ancestors()
    joined = " ".join(ancestors)
    for vendor, markers in LLM_MARKERS:
        if any(m in joined for m in markers):
            return vendor, ancestors
    if any(n in {"agy", "agy.exe"} for n in ancestors) or re.search(
        r"(?:^|[\s/\\])agy(?:\.exe)?(?:\s|$)", joined, re.I
    ):
        return "antigravity", ancestors
    env_vendor = str(active_env.get("LLM_VENDOR", "")).strip().lower()
    if env_vendor in KNOWN_VENDORS:
        return env_vendor, ancestors
    if (
        str(active_env.get("CLAUDECODE", "")).strip() == "1"
        or str(active_env.get("AI_AGENT", "")).strip().lower().startswith("claude-code")
        or bool(str(active_env.get("CLAUDE_CODE_ENTRYPOINT", "")).strip())
    ):
        return "claude", ancestors
    if not ancestors:
        return "unknown_llm", ancestors
    if os.name == "nt" and not any(n in POSIX_ROOTS for n in ancestors):
        if all(n in WIN_NEUTRAL for n in ancestors) and any(n in WIN_UI for n in ancestors):
            if ancestors[-1] not in WIN_SHELLS:
                return "owner", ancestors
        return "unknown_llm", ancestors
    if all(n in POSIX_NEUTRAL for n in ancestors) and any(n in POSIX_TERMS for n in ancestors):
        return "owner", ancestors
    ssh_allowed = POSIX_NEUTRAL | POSIX_SSH_DAEMONS
    if all(n in ssh_allowed for n in ancestors) and any(n in POSIX_SSH_DAEMONS for n in ancestors):
        tty_active = _stdin_is_tty() if is_tty is None else bool(is_tty)
        if tty_active and str(active_env.get("SSH_TTY", "")).strip():
            return "owner", ancestors
    return "unknown_llm", ancestors


def log_event(action: str, details: dict[str, Any]) -> None:
    try:
        lp = log_path()
        lp.parent.mkdir(parents=True, exist_ok=True)
        with lp.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"ts": utc_now(), "action": action, **details}) + "\n")
    except OSError:
        return


def save_state(path: Path, state: dict[str, Any], actor: str) -> None:
    state["updated_at"] = utc_now()
    state["updated_by"] = actor
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    tmp.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def load_state(path: Path, *, create: bool = True) -> dict[str, Any]:
    if not path.exists():
        state: dict[str, Any] = {
            "schema": SCHEMA,
            "master_panic": False,
            "note": "Initial baseline",
            "vendors": {v: {"enabled": True, "reason": "default"} for v in KNOWN_VENDORS},
            "scopes": dict(DEFAULT_SCOPES),
        }
        if create:
            save_state(path, state, "init")
        return state
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            raise ValueError("invalid root")
        data.setdefault("master_panic", False)
        data.setdefault("vendors", {})
        data.setdefault("scopes", dict(DEFAULT_SCOPES))
        return data
    except (OSError, ValueError):
        return {
            "schema": SCHEMA,
            "master_panic": True,
            "note": "State unreadable — failing closed",
            "vendors": {},
            "scopes": dict(DEFAULT_SCOPES),
        }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="killswitch_gate", description="Standalone AI agent killswitch gate.")
    ap.add_argument("--state", help="Override state JSON path")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_st = sub.add_parser("status")
    p_st.add_argument("--json", action="store_true", help="Emit JSON output (default)")
    p_chk = sub.add_parser("check")
    p_chk.add_argument("--action", default="any")
    p_chk.add_argument("--target", default="")
    p_chk.add_argument(
        "--hook-format",
        choices=("none", "claude", "cursor", "codex", "gemini", "antigravity"),
        default="none",
    )
    p_pan = sub.add_parser("panic")
    p_pan.add_argument("--reason", default="Emergency panic")
    p_res = sub.add_parser("resume")
    p_res.add_argument("--reason", default="Resumed by owner")
    for verb in ("on", "off"):
        p_v = sub.add_parser(verb)
        p_v.add_argument("vendor")
        p_v.add_argument("--reason", default="")
    for verb in ("scope-on", "scope-off"):
        p_s = sub.add_parser(verb)
        p_s.add_argument("scope")
    args = ap.parse_args(argv)

    path = state_path(args.state)
    state = load_state(path, create=args.cmd not in ("status", "check"))
    caller, chain = detect_caller()

    if args.cmd == "status":
        print(json.dumps({"caller": caller, "master_panic": state["master_panic"], "state_file": str(path)}, indent=2))
        return 0

    if args.cmd == "check":
        def _refuse(reason_code: str, msg: str) -> int:
            log_event("block", {"caller": caller, "action": args.action, "reason": reason_code})
            fmt = getattr(args, "hook_format", "none")
            if fmt != "none":
                if fmt == "antigravity":
                    payload = {"decision": "deny", "reason": msg}
                elif fmt == "cursor":
                    payload = {"continue": False, "permission": "deny", "userMessage": msg}
                else:
                    payload = {"decision": "block", "reason": msg}
                print(json.dumps(payload, separators=(",", ":")))
                print(msg, file=sys.stderr)
                return 2
            print(msg, file=sys.stderr)
            return EXIT_REFUSED

        if caller == "owner":
            return EXIT_ALLOWED
        if state.get("master_panic"):
            return _refuse("master_panic", "REFUSED: MASTER PANIC ACTIVE")
        if caller == "unknown_llm":
            return _refuse("unknown_llm", "REFUSED: UNKNOWN_LLM caller ancestry")
        vinfo = state.get("vendors", {}).get(caller, {"enabled": True})
        if not vinfo.get("enabled", True):
            return _refuse("vendor_disabled", f"REFUSED: vendor '{caller}' disabled")
        if args.action in state.get("scopes", {}) and not state["scopes"][args.action]:
            return _refuse("scope_disabled", f"REFUSED: scope '{args.action}' disabled")
        return EXIT_ALLOWED

    if args.cmd == "panic":
        state["master_panic"] = True
        state["note"] = args.reason
        save_state(path, state, f"{caller}-panic")
        log_event("panic_triggered", {"caller": caller, "reason": args.reason})
        print("MASTER PANIC ACTIVATED")
        return 0

    if args.cmd == "resume":
        if caller != "owner":
            log_event("admin_denied", {"caller": caller, "action": "resume", "ancestors": chain})
            print(f"REFUSED: resume is owner-only (caller={caller})", file=sys.stderr)
            return EXIT_REFUSED
        state["master_panic"] = False
        state["note"] = args.reason
        save_state(path, state, "owner-resume")
        log_event("panic_cleared", {"reason": args.reason})
        print("MASTER PANIC CLEARED")
        return 0

    if args.cmd in ("on", "off"):
        vendor = args.vendor.lower().strip()
        if not VENDOR_RE.fullmatch(vendor):
            return 2
        enabling = args.cmd == "on"
        if enabling and caller != "owner":
            log_event("admin_denied", {"caller": caller, "action": f"on {vendor}"})
            print(f"REFUSED: enabling '{vendor}' is owner-only (caller={caller})", file=sys.stderr)
            return EXIT_REFUSED
        state.setdefault("vendors", {})[vendor] = {"enabled": enabling, "reason": args.reason or args.cmd}
        save_state(path, state, f"{caller}-cli")
        print(f"vendor '{vendor}' -> {'ON' if enabling else 'OFF'}")
        return 0

    scope = args.scope.lower().strip()
    if not VENDOR_RE.fullmatch(scope):
        return 2
    enabling = args.cmd == "scope-on"
    if enabling and caller != "owner":
        log_event("admin_denied", {"caller": caller, "action": f"scope-on {scope}"})
        print(f"REFUSED: enabling scope '{scope}' is owner-only (caller={caller})", file=sys.stderr)
        return EXIT_REFUSED
    state.setdefault("scopes", {})[scope] = enabling
    save_state(path, state, f"{caller}-cli")
    print(f"scope '{scope}' -> {'ACTIVE' if enabling else 'DISABLED'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
