"""OS process-tree ancestry & caller classification for Windows, Linux, and macOS.

Zero external dependencies (Python 3.10+ stdlib).
"""

from __future__ import annotations

import ctypes
import os
import re
import socket
import struct
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

if os.name == "nt":
    import ctypes.wintypes

LINUX_ANCESTRY = sys.platform.startswith("linux")
MACOS_ANCESTRY = sys.platform == "darwin"
ANCESTRY_SUPPORTED = os.name == "nt" or LINUX_ANCESTRY or MACOS_ANCESTRY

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

# Order matters: more specific markers first.
LLM_MARKERS: tuple[tuple[str, tuple[str, ...]], ...] = (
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
_AGY_BIN_RE = re.compile(r"(?:^|[\s/\\])agy(?:\.exe)?(?:\s|$)", re.I)


def match_llm_marker(joined: str, names: list[str] | None = None) -> str | None:
    """Return canonical LLM vendor if any known marker or exact `agy` binary matches."""
    for vendor, markers in LLM_MARKERS:
        if any(marker in joined for marker in markers):
            return vendor
    if names and any(name in {"agy", "agy.exe"} for name in names):
        return "antigravity"
    if _AGY_BIN_RE.search(joined):
        return "antigravity"
    return None

# Windows classification sets
SERVICE_ROOTS = ("svchost.exe", "services.exe", "taskhostw.exe")
INTERACTIVE_SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe"}
UI_ANCHORS = {"explorer.exe", "windowsterminal.exe", "mintty.exe", "alacritty.exe", "wezterm-gui.exe"}
MSYS_SHELLS = {"bash.exe", "sh.exe"}
SYSTEM_ROOTS = {
    "wininit.exe",
    "winlogon.exe",
    "userinit.exe",
    "sihost.exe",
    "runtimebroker.exe",
    "system",
    "[system process]",
}
NEUTRAL_NAMES = (
    INTERACTIVE_SHELLS
    | UI_ANCHORS
    | MSYS_SHELLS
    | SYSTEM_ROOTS
    | set(SERVICE_ROOTS)
    | {
        "python.exe",
        "py.exe",
        "conhost.exe",
        "openconsole.exe",
        "git-bash.exe",
        "git.exe",
        "ssh.exe",
        "scp.exe",
        "sftp.exe",
        "plink.exe",
    }
)

MSYS_PS_CANDIDATES = (
    r"C:\Program Files\Git\usr\bin\ps.exe",
    r"C:\Program Files (x86)\Git\usr\bin\ps.exe",
)

# POSIX / Linux / macOS classification sets
POSIX_INTERPRETERS = {"python", "node", "bun", "deno"}
POSIX_MAX_DEPTH = 64
_PYTHON_NAME_RE = re.compile(r"python[0-9.]*")

POSIX_SHELLS = {"bash", "sh", "dash", "zsh", "fish", "ksh", "tcsh"}
POSIX_SSH_DAEMONS = {"sshd", "sshd-session"}
LINUX_TERMINALS = {
    "login",
    "agetty",
    "gnome-terminal-server",
    "konsole",
    "xterm",
    "alacritty",
    "kitty",
    "tilix",
    "xfce4-terminal",
    "terminator",
    "foot",
    "wezterm-gui",
    "ghostty",
}
LINUX_ROOTS = {"systemd", "init"}
LINUX_NEUTRAL = POSIX_SHELLS | LINUX_TERMINALS | LINUX_ROOTS | {"sudo", "su"}

MACOS_TERMINALS = {
    "login",
    "terminal",
    "iterm2",
    "itermserver",
    "wezterm-gui",
    "alacritty",
    "kitty",
    "ghostty",
    "warp",
    "hyper",
}
MACOS_ROOTS = {"launchd"}
MACOS_NEUTRAL = POSIX_SHELLS | MACOS_TERMINALS | MACOS_ROOTS | {"sudo", "su"}

BROWSER_NAMES = {
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "chrome",
    "chromium",
    "firefox",
    "brave",
    "safari",
    "google chrome",
    "arc",
    "brave browser",
    "microsoft edge",
}


def _posix_name(basename: str) -> str:
    """Normalizes executable names (e.g., `-zsh` -> `zsh`, `python3.12` -> `python`)."""
    name = basename.strip().lstrip("-").lower()
    return "python" if _PYTHON_NAME_RE.fullmatch(name) else name


def _interpreter_script(name: str, argv: list[str]) -> str | None:
    """Returns the script path an interpreter executes, or '' for inline/REPL, or None if unparsable."""
    takes_value = {
        "python": {"-W", "-X", "-Q"},
        "node": {"-r", "--require", "--import", "--loader"},
        "bun": set(),
        "deno": set(),
    }[name]
    inline = {
        "python": {"-c"},
        "node": {"-e", "--eval", "-p", "--print"},
        "bun": {"-e", "--eval"},
        "deno": {"eval"},
    }[name]
    args = argv[1:]
    if name in {"deno", "bun"} and args and args[0] == "run":
        args = args[1:]
    idx = 0
    while idx < len(args):
        arg = args[idx]
        if arg in inline:
            return ""
        if name == "python" and arg == "-m":
            return args[idx + 1] if idx + 1 < len(args) else None
        if name == "python" and arg.startswith("-m") and len(arg) > 2:
            return arg[2:]
        if name == "python" and arg.startswith("-c"):
            return ""
        if arg == "--":
            return args[idx + 1] if idx + 1 < len(args) else ""
        if arg.startswith("-"):
            idx += 2 if arg in takes_value else 1
            continue
        return arg
    return ""


# --------------------------------------------------------------------------- Windows ancestry


def _parse_msys_ps(out: str) -> dict[int, int]:
    """Parses Git/MSYS `ps -e` output into {winpid: parent_winpid}."""
    win_of: dict[int, int] = {}
    parent_of: dict[int, int] = {}
    for line in out.splitlines()[1:]:
        parts = line.split()
        if parts and not parts[0].isdigit():
            parts = parts[1:]  # optional leading status column (S/I)
        if len(parts) < 4 or not all(x.isdigit() for x in parts[:4]):
            continue
        mpid, mppid, winpid = int(parts[0]), int(parts[1]), int(parts[3])
        win_of[mpid] = winpid
        parent_of[mpid] = mppid
    result: dict[int, int] = {}
    for mpid, winpid in win_of.items():
        parent_win = win_of.get(parent_of.get(mpid, 0), 0)
        if parent_win and parent_win != winpid:
            result[winpid] = parent_win
    return result


def _msys_parent_winpids() -> dict[int, int]:
    ps = next((p for p in MSYS_PS_CANDIDATES if os.path.exists(p)), None)
    if not ps:
        return {}
    try:
        proc = subprocess.run(
            [ps, "-e"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            stdin=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return _parse_msys_ps(proc.stdout)
    except (OSError, subprocess.SubprocessError):
        return {}


def _read_windows_ancestors(start_pid: int | None = None) -> list[str]:
    if os.name != "nt":
        return []
    try:
        th32cs_snapprocess = 0x00000002

        class _ProcessEntry32(ctypes.Structure):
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

        h_snap = ctypes.windll.kernel32.CreateToolhelp32Snapshot(th32cs_snapprocess, 0)
        if h_snap == -1:
            return []

        pe = _ProcessEntry32()
        pe.dwSize = ctypes.sizeof(_ProcessEntry32)
        procs: dict[int, tuple[int, str]] = {}
        try:
            if ctypes.windll.kernel32.Process32First(h_snap, ctypes.byref(pe)):
                while True:
                    procs[pe.th32ProcessID] = (
                        pe.th32ParentProcessID,
                        pe.szExeFile.decode("ansi", errors="ignore").lower(),
                    )
                    if not ctypes.windll.kernel32.Process32Next(h_snap, ctypes.byref(pe)):
                        break
        finally:
            ctypes.windll.kernel32.CloseHandle(h_snap)

        ancestors: list[str] = []
        chain: list[int] = []
        pid = start_pid or os.getpid()
        visited: set[int] = set()
        msys: dict[int, int] | None = None
        while True:
            while pid in procs and pid != 0 and pid not in visited:
                visited.add(pid)
                chain.append(pid)
                ppid, name = procs[pid]
                ancestors.append(name)
                pid = ppid
            if ancestors and ancestors[-1] == "explorer.exe":
                break
            if msys is None:
                msys = _msys_parent_winpids()
            nxt = 0
            for known in chain:
                cand = msys.get(known, 0)
                if cand and cand in procs and cand not in visited:
                    nxt = cand
                    break
            if not nxt:
                break
            pid = nxt
        return ancestors
    except (OSError, AttributeError, ValueError):
        return []


# --------------------------------------------------------------------------- Linux ancestry


def _linux_stat(proc: Path, pid: int) -> tuple[int, int] | None:
    """Returns (ppid, start_time) from /proc/<pid>/stat, or None."""
    try:
        raw = (proc / str(pid) / "stat").read_bytes().decode("utf-8", "replace")
        rest = raw[raw.rindex(")") + 2 :].split()
        return int(rest[1]), int(rest[19])
    except (OSError, ValueError, IndexError):
        return None


def _linux_entry(proc: Path, pid: int) -> tuple[str, str] | None:
    """Returns (normalized_name, marker_text) for one Linux PID, or None to refuse."""
    base = proc / str(pid)
    try:
        exe = os.readlink(base / "exe")
    except OSError:
        exe = ""
    try:
        comm: str | None = (base / "comm").read_bytes().decode("utf-8", "replace").strip()
    except OSError:
        comm = None
    try:
        raw_cmdline = (base / "cmdline").read_bytes()
        argv: list[str] | None = [part.decode("utf-8", "replace") for part in raw_cmdline.split(b"\0") if part]
    except OSError:
        argv = None

    exe = exe.removesuffix(" (deleted)")
    if exe:
        name = _posix_name(os.path.basename(exe))
    elif comm and argv is not None:
        name = _posix_name(comm)
    else:
        return None

    if name in POSIX_INTERPRETERS:
        if argv is None:
            return None
        script = _interpreter_script(name, argv)
        if script is None:
            return None
        return name, script.lower()
    parts = (exe, comm or "") if exe else (comm or "", argv[0] if argv else "")
    return name, " ".join(part for part in parts if part).lower()


def read_linux_ancestry(
    start_pid: int | None = None,
    proc_root: str = "/proc",
) -> list[tuple[str, str]] | None:
    """Walks the Linux process tree from start_pid to PID 1 with PID-reuse validation."""
    proc = Path(proc_root)
    pid = start_pid or os.getpid()
    chain: list[tuple[int, int, int]] = []
    entries: list[tuple[str, str]] = []
    seen: set[int] = set()
    while pid > 0:
        if pid in seen or len(chain) >= POSIX_MAX_DEPTH:
            return None
        seen.add(pid)
        stat = _linux_stat(proc, pid)
        if stat is None:
            return None
        ppid, start = stat
        if chain and start > chain[-1][1]:
            return None
        entry = _linux_entry(proc, pid)
        if entry is None:
            return None
        chain.append((pid, start, ppid))
        entries.append(entry)
        pid = ppid
    if not chain or chain[-1][0] != 1:
        return None
    for cpid, start, ppid in chain:
        if _linux_stat(proc, cpid) != (ppid, start):
            return None
    return entries


# --------------------------------------------------------------------------- macOS ancestry


def _parse_macos_ps(out: str) -> dict[int, tuple[int, str]]:
    """Parses `ps -axo pid=,ppid=,comm=` output into {pid: (ppid, comm)}."""
    table: dict[int, tuple[int, str]] = {}
    for line in out.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split(None, 2)
        if len(parts) < 3 or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        table[int(parts[0])] = (int(parts[1]), parts[2].strip())
    return table


def _macos_pid_args(pid: int) -> list[str]:
    """Reads argv for a single macOS PID via `/bin/ps -ww -p <pid> -o args=`."""
    try:
        proc = subprocess.run(
            ["/bin/ps", "-ww", "-p", str(pid), "-o", "args="],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            stdin=subprocess.DEVNULL,
        )
        raw = proc.stdout.strip()
        return raw.split() if raw else []
    except (OSError, subprocess.SubprocessError):
        return []


def _macos_entry(pid: int, comm: str, args_loader: Any = _macos_pid_args) -> tuple[str, str] | None:
    """Returns (normalized_name, marker_text) for one macOS process."""
    if not comm:
        return None
    base = os.path.basename(comm.rstrip("/"))
    name = _posix_name(base)
    if name in POSIX_INTERPRETERS:
        argv = args_loader(pid)
        if not argv:
            return None
        script = _interpreter_script(name, argv)
        if script is None:
            return None
        return name, script.lower()
    return name, comm.lower()


def read_macos_ancestry(
    start_pid: int | None = None,
    ps_table: dict[int, tuple[int, str]] | None = None,
    args_loader: Any = _macos_pid_args,
) -> list[tuple[str, str]] | None:
    """Walks the macOS process tree from start_pid up to launchd (PID 1)."""
    if ps_table is None:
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
                return None
            ps_table = _parse_macos_ps(proc.stdout)
        except (OSError, subprocess.SubprocessError):
            return None

    pid = start_pid or os.getpid()
    entries: list[tuple[str, str]] = []
    seen: set[int] = set()
    last_pid = 0
    while pid > 0:
        if pid in seen or len(entries) >= POSIX_MAX_DEPTH:
            return None
        if pid not in ps_table:
            return None
        seen.add(pid)
        last_pid = pid
        ppid, comm = ps_table[pid]
        entry = _macos_entry(pid, comm, args_loader=args_loader)
        if entry is None:
            return None
        entries.append(entry)
        if pid == 1:
            break
        pid = ppid
    if not entries or last_pid != 1:
        return None
    return entries


# --------------------------------------------------------------------------- unified ancestry & classification


def get_process_ancestor_names(start_pid: int | None = None) -> list[str]:
    """Returns executable names of ancestor processes from caller upwards."""
    if os.name == "nt":
        return _read_windows_ancestors(start_pid)
    if LINUX_ANCESTRY:
        entries = read_linux_ancestry(start_pid)
        return [name for name, _text in entries] if entries else []
    if MACOS_ANCESTRY:
        entries = read_macos_ancestry(start_pid)
        return [name for name, _text in entries] if entries else []
    return []


def claude_code_env(env: Mapping[str, Any]) -> bool:
    """True when environment carries markers Claude Code sets on child processes."""
    return (
        str(env.get("CLAUDECODE", "")).strip() == "1"
        or str(env.get("AI_AGENT", "")).strip().lower().startswith("claude-code")
        or bool(str(env.get("CLAUDE_CODE_ENTRYPOINT", "")).strip())
    )


def _stdin_is_tty() -> bool:
    try:
        return bool(sys.stdin and sys.stdin.isatty())
    except (OSError, ValueError):
        return False


def _classify_posix(
    entries: list[tuple[str, str]] | None,
    env: Mapping[str, Any],
    *,
    terminals: set[str],
    roots: set[str],
    neutral: set[str],
    is_tty: bool | None = None,
) -> str:
    if entries:
        joined = " ".join(text for _name, text in entries)
        matched = match_llm_marker(joined, [name for name, _text in entries])
        if matched:
            return matched
    env_vendor = str(env.get("LLM_VENDOR", "")).strip().lower()
    if env_vendor in KNOWN_VENDORS:
        return env_vendor
    if claude_code_env(env):
        return "claude"
    if not entries:
        return "unknown_llm"
    names = [name for name, _text in entries]
    if names[0] == "python":
        names = names[1:]
    if not names:
        return "unknown_llm"
    if all(name in neutral for name in names):
        if any(name in terminals for name in names):
            return "owner"
        if any(name in POSIX_SHELLS for name in names):
            return "unknown_llm"
        if names[-1] in roots:
            return "service"
        return "unknown_llm"
    # Interactive human SSH session: requires verified sshd/sshd-session ancestry,
    # SSH_TTY env, and an attached TTY. Non-interactive `ssh host "cmd"` stays
    # fail-closed as unknown_llm so remote LLM commands cannot restore access.
    ssh_allowed = neutral | POSIX_SSH_DAEMONS
    if all(name in ssh_allowed for name in names) and any(name in POSIX_SSH_DAEMONS for name in names):
        tty_active = _stdin_is_tty() if is_tty is None else bool(is_tty)
        if tty_active and str(env.get("SSH_TTY", "")).strip():
            return "owner"
    return "unknown_llm"


def classify_linux(
    entries: list[tuple[str, str]] | None,
    env: Mapping[str, Any],
    *,
    is_tty: bool | None = None,
) -> str:
    return _classify_posix(
        entries,
        env,
        terminals=LINUX_TERMINALS,
        roots=LINUX_ROOTS,
        neutral=LINUX_NEUTRAL,
        is_tty=is_tty,
    )


def classify_macos(
    entries: list[tuple[str, str]] | None,
    env: Mapping[str, Any],
    *,
    is_tty: bool | None = None,
) -> str:
    return _classify_posix(
        entries,
        env,
        terminals=MACOS_TERMINALS,
        roots=MACOS_ROOTS,
        neutral=MACOS_NEUTRAL,
        is_tty=is_tty,
    )


def cut_chain_vendor(ancestors: list[str], env: Mapping[str, Any]) -> str:
    """Verdict when a Windows walk dead-ended without reaching a live owner/service anchor."""
    if ancestors and all(name in NEUTRAL_NAMES for name in ancestors) and claude_code_env(env):
        return "claude"
    return "unknown_llm"


def detect_vendor(
    ancestors: list[str] | None = None,
    env: Mapping[str, Any] | None = None,
) -> str:
    """Identifies the caller (`owner`, `service`, a known LLM vendor, or `unknown_llm`).

    Security order:
      1. Any LLM executable in the ancestor chain wins (cannot spoof via env).
      2. LLM_VENDOR may only select a known vendor, never `owner`.
      3. Detached/orphan shells never qualify as `owner` (fail-closed).
      4. `owner` requires a verified chain anchored to an interactive terminal/UI.
    """
    active_env: Mapping[str, Any] = os.environ if env is None else env
    if ancestors is None and LINUX_ANCESTRY:
        return classify_linux(read_linux_ancestry(), active_env)
    if ancestors is None and MACOS_ANCESTRY:
        return classify_macos(read_macos_ancestry(), active_env)
    if ancestors is None:
        ancestors = get_process_ancestor_names()

    joined = " ".join(ancestors)
    matched = match_llm_marker(joined, ancestors)
    if matched:
        return matched

    env_vendor = str(active_env.get("LLM_VENDOR", "")).strip().lower()
    if env_vendor in KNOWN_VENDORS:
        return env_vendor

    if not ancestors:
        return "unknown_llm"
    if "pythonw.exe" in ancestors:
        return "service"
    if ancestors[-1] in MSYS_SHELLS:
        return cut_chain_vendor(ancestors, active_env)
    if not all(name in NEUTRAL_NAMES for name in ancestors):
        return "unknown_llm"
    if ancestors[-1] in INTERACTIVE_SHELLS or claude_code_env(active_env):
        return cut_chain_vendor(ancestors, active_env)
    if any(name in UI_ANCHORS for name in ancestors):
        return "owner"
    if any(name in SERVICE_ROOTS for name in ancestors):
        return "service"
    if any(name in INTERACTIVE_SHELLS for name in ancestors):
        return "owner"
    return cut_chain_vendor(ancestors, active_env)


# --------------------------------------------------------------------------- loopback peer PID & web actor


def _parse_lsof_peer(out: str, client_port: int, server_port: int) -> int:
    """Parses `lsof -nP -iTCP:<port> -sTCP:ESTABLISHED -F pn` to find client PID."""
    current_pid = 0
    needle = f"127.0.0.1:{client_port}->127.0.0.1:{server_port}"
    needle_v6 = f"[::1]:{client_port}->[::1]:{server_port}"
    for line in out.splitlines():
        if line.startswith("p") and line[1:].isdigit():
            current_pid = int(line[1:])
        elif line.startswith("n") and current_pid:
            name = line[1:]
            if needle in name or needle_v6 in name:
                return current_pid
    return 0


def _linux_tcp_peer_pid(client_port: int, server_port: int, proc_root: str = "/proc") -> int:
    """Finds the PID owning loopback socket 127.0.0.1:client_port -> 127.0.0.1:server_port."""
    proc = Path(proc_root)
    target_local = f"0100007F:{client_port:04X}"
    target_remote = f"0100007F:{server_port:04X}"
    inode = ""
    try:
        for line in (proc / "net" / "tcp").read_text(encoding="utf-8", errors="replace").splitlines()[1:]:
            cols = line.split()
            if len(cols) >= 10 and cols[1].upper() == target_local and cols[2].upper() == target_remote:
                inode = cols[9]
                break
    except OSError:
        return 0
    if not inode or inode == "0":
        return 0
    want = f"socket:[{inode}]"
    try:
        for entry in proc.iterdir():
            if not entry.name.isdigit():
                continue
            fd_dir = entry / "fd"
            try:
                for fd in fd_dir.iterdir():
                    try:
                        if os.readlink(fd) == want:
                            return int(entry.name)
                    except OSError:
                        continue
            except OSError:
                continue
    except OSError:
        return 0
    return 0


def tcp_peer_pid(client_port: int, server_port: int) -> int:
    """Returns PID of the local process holding the client side of a loopback connection."""
    if os.name == "nt":
        try:
            iphlpapi = ctypes.windll.iphlpapi
            size = ctypes.wintypes.DWORD(0)
            iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, 2, 5, 0)
            buf = ctypes.create_string_buffer(size.value + 8192)
            size = ctypes.wintypes.DWORD(len(buf))
            if iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, 2, 5, 0) != 0:
                return 0
            (count,) = struct.unpack_from("<I", buf, 0)
            for idx in range(count):
                _st, _la, lport, _ra, rport, pid = struct.unpack_from("<6I", buf, 4 + idx * 24)
                if socket.ntohs(lport & 0xFFFF) == client_port and socket.ntohs(rport & 0xFFFF) == server_port:
                    return int(pid)
        except (OSError, AttributeError, struct.error):
            return 0
        return 0

    if LINUX_ANCESTRY:
        return _linux_tcp_peer_pid(client_port, server_port)

    if MACOS_ANCESTRY:
        try:
            proc = subprocess.run(
                ["/usr/sbin/lsof", "-nP", f"-iTCP:{server_port}", "-sTCP:ESTABLISHED", "-F", "pn"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
                stdin=subprocess.DEVNULL,
            )
            return _parse_lsof_peer(proc.stdout, client_port, server_port)
        except (OSError, subprocess.SubprocessError):
            return 0
    return 0


def web_actor(names: list[str]) -> str:
    """Classifies the caller behind a local dashboard request.

    A browser without an LLM ancestor counts as `owner`.
    """
    joined = " ".join(names)
    matched = match_llm_marker(joined, names)
    if matched:
        return matched
    if any(name in BROWSER_NAMES for name in names):
        return "owner"
    return detect_vendor(names, env={})
