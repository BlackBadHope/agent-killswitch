"""Hardened OS-level Absolute Killswitch: network cutoff, process freeze, and ACL hardening.

Zero external dependencies (Python 3.10+ stdlib only).

All mutating functions accept `--dry-run` plus injectable `runner` / `resolver` /
`signaler` / `process_table` / `platform_name` hooks so every backend (Linux
nftables/iptables, Windows netsh/icacls, macOS pf/chown) is hermetically tested
without touching live host firewall rules, ACLs, or processes.
"""

from __future__ import annotations

import ctypes
import ipaddress
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from . import ancestry

if os.name == "nt":
    import ctypes.wintypes

NFT_TABLE_NAME = "agent_killswitch_net"
IPTABLES_CHAIN_NAME = "AGENT_KILLSWITCH_OUT"
WINDOWS_RULE_PREFIX = "AgentKillswitch_Block_"
MACOS_PF_ANCHOR = "com.agent-killswitch/cutoff"

DEFAULT_LLM_HOSTS: tuple[str, ...] = (
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "api2.cursor.sh",
    "api.githubcopilot.com",
    "openrouter.ai",
    "api.x.ai",
    "api.mistral.ai",
    "api.deepseek.com",
)

ALWAYS_ALLOW_HOSTS: tuple[str, ...] = (
    "integrityharness.dev",
    "www.integrityharness.dev",
    "integrity.subnet.zp.ua",
    "localhost",
)

ALWAYS_ALLOW_PORTS: dict[str, tuple[int, ...]] = {
    "ssh_tcp": (22,),
    "dns_udp_tcp": (53,),
}

BLOCKED_LLM_PORTS: tuple[int, ...] = (80, 443)

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
    re.IGNORECASE,
)
_WINDOWS_RULE_LINE_RE = re.compile(r"^\s*Rule Name:\s*(AgentKillswitch_Block_\S+)\s*$", re.IGNORECASE)
_VENDOR_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")

_PROTECTED_PROCESS_NAMES: frozenset[str] = frozenset(
    ancestry.POSIX_SHELLS
    | ancestry.LINUX_TERMINALS
    | ancestry.MACOS_TERMINALS
    | ancestry.LINUX_ROOTS
    | ancestry.MACOS_ROOTS
    | ancestry.POSIX_SSH_DAEMONS
    | ancestry.INTERACTIVE_SHELLS
    | ancestry.UI_ANCHORS
    | ancestry.MSYS_SHELLS
    | ancestry.SYSTEM_ROOTS
    | set(ancestry.SERVICE_ROOTS)
    | ancestry.BROWSER_NAMES
    | {"sudo", "su", "conhost.exe", "openconsole.exe", "git-bash.exe", "ssh", "ssh.exe", "tmux", "screen"}
)


@dataclass(frozen=True)
class CommandResult:
    """Minimal result shape returned by command runners."""

    returncode: int
    stdout: str = ""
    stderr: str = ""


CommandRunner = Callable[[Sequence[str], str | None], CommandResult]
HostResolver = Callable[[str], list[str]]
SignalSender = Callable[[int, int], None]


@dataclass(frozen=True)
class ProcessRecord:
    """Normalized running process entry used by freeze/thaw."""

    pid: int
    ppid: int
    name: str
    cmdline: str = ""
    vendor: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class NetworkPlan:
    """Structured plan/result for `net-cut`, `net-restore`, and `net-status`."""

    action: str
    platform: str
    backend: str
    dry_run: bool
    ok: bool = True
    active: bool | None = None
    blocked_hosts: list[str] = field(default_factory=list)
    allowed_hosts: list[str] = field(default_factory=list)
    blocked_ipv4: list[str] = field(default_factory=list)
    blocked_ipv6: list[str] = field(default_factory=list)
    allowed_ipv4: list[str] = field(default_factory=list)
    allowed_ipv6: list[str] = field(default_factory=list)
    unresolved_hosts: list[str] = field(default_factory=list)
    blocked_binaries: list[str] = field(default_factory=list)
    ruleset: str = ""
    commands: list[list[str]] = field(default_factory=list)
    rollback_commands: list[list[str]] = field(default_factory=list)
    active_rules: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def detect_platform(override: str | None = None) -> str:
    """Returns canonical platform name: `linux`, `windows`, or `macos`."""
    if override:
        key = override.strip().lower()
        if key in ("linux", "windows", "macos"):
            return key
        if key in ("nt", "win32"):
            return "windows"
        if key == "darwin":
            return "macos"
        raise ValueError(f"Unsupported platform {override!r}")
    if os.name == "nt":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def is_elevated(platform_name: str | None = None) -> bool:
    """Returns True when the current process holds root/Administrator privileges."""
    plat = detect_platform(platform_name)
    if plat == "windows":
        if os.name != "nt":
            return False
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (OSError, AttributeError):
            return False
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid is not None and geteuid() == 0)


def default_runner(cmd: Sequence[str], stdin_text: str | None = None) -> CommandResult:
    """Executes an OS command safely without shell interpolation."""
    try:
        proc = subprocess.run(
            list(cmd),
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
        )
        return CommandResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)
    except OSError as exc:
        return CommandResult(returncode=127, stdout="", stderr=str(exc))


def validate_endpoint(entry: str) -> str:
    """Validates a hostname or IP literal to prevent firewall syntax injection."""
    clean = entry.strip().rstrip(".").lower()
    if not clean:
        raise ValueError("Empty endpoint entry")
    try:
        return str(ipaddress.ip_address(clean))
    except ValueError:
        pass
    if not _HOSTNAME_RE.fullmatch(clean):
        raise ValueError(f"Invalid hostname or IP address: {entry!r}")
    return clean


def load_endpoints_file(path: str | Path) -> list[str]:
    """Reads additional LLM hostnames/IPs from a newline-delimited file."""
    target = Path(path)
    endpoints: list[str] = []
    for raw_line in target.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        endpoints.append(validate_endpoint(line))
    return endpoints


def default_resolver(host: str) -> list[str]:
    """Resolves a hostname (or literal IP) to sorted unique IPv4/IPv6 strings."""
    try:
        addr = ipaddress.ip_address(host)
        return [str(addr)]
    except ValueError:
        pass
    ips: set[str] = set()
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError:
        return []
    for _family, _socktype, _proto, _canon, sockaddr in infos:
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            ips.add(str(ipaddress.ip_address(raw_ip)))
        except ValueError:
            continue
    return sorted(ips)


def _split_and_filter_ips(
    raw_ips: Iterable[str],
    *,
    exclude_ips: set[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Splits valid IPs into sorted unique (ipv4, ipv6), always stripping loopback & excluded IPs."""
    excluded = exclude_ips or set()
    v4: set[str] = set()
    v6: set[str] = set()
    for raw in raw_ips:
        try:
            addr = ipaddress.ip_address(raw.strip())
        except ValueError:
            continue
        canonical = str(addr)
        if addr.is_loopback or canonical in excluded:
            continue
        if isinstance(addr, ipaddress.IPv4Address):
            v4.add(canonical)
        else:
            v6.add(canonical)
    return sorted(v4), sorted(v6)


def resolve_endpoint_sets(
    *,
    endpoints_file: str | Path | None = None,
    allow_hosts: Sequence[str] | None = None,
    resolver: HostResolver = default_resolver,
) -> dict[str, list[str]]:
    """Resolves blocked and anti-lockout allowed hosts into safe disjoint IP sets."""
    allowed_host_set: set[str] = {validate_endpoint(h) for h in ALWAYS_ALLOW_HOSTS}
    for host in allow_hosts or ():
        allowed_host_set.add(validate_endpoint(host))
    allowed_hosts_sorted = sorted(allowed_host_set)

    raw_allow_ips: set[str] = set()
    for host in allowed_hosts_sorted:
        for ip_str in resolver(host):
            try:
                addr = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            if not addr.is_loopback:
                raw_allow_ips.add(str(addr))
    allowed_v4, allowed_v6 = _split_and_filter_ips(raw_allow_ips)
    allow_ip_union = set(allowed_v4) | set(allowed_v6)

    candidate_hosts: list[str] = list(DEFAULT_LLM_HOSTS)
    if endpoints_file is not None:
        candidate_hosts.extend(load_endpoints_file(endpoints_file))

    blocked_hosts: list[str] = []
    seen_blocked: set[str] = set()
    for host in candidate_hosts:
        clean = validate_endpoint(host)
        if clean in allowed_host_set or clean in seen_blocked:
            continue
        seen_blocked.add(clean)
        blocked_hosts.append(clean)

    raw_block_ips: set[str] = set()
    unresolved: list[str] = []
    for host in blocked_hosts:
        resolved = resolver(host)
        if not resolved:
            unresolved.append(host)
            continue
        raw_block_ips.update(resolved)

    blocked_v4, blocked_v6 = _split_and_filter_ips(raw_block_ips, exclude_ips=allow_ip_union)
    return {
        "blocked_hosts": blocked_hosts,
        "allowed_hosts": allowed_hosts_sorted,
        "blocked_ipv4": blocked_v4,
        "blocked_ipv6": blocked_v6,
        "allowed_ipv4": allowed_v4,
        "allowed_ipv6": allowed_v6,
        "unresolved_hosts": unresolved,
    }


# --------------------------------------------------------------------------- Ruleset & command builders


def build_nftables_ruleset(
    *,
    blocked_ipv4: Sequence[str],
    blocked_ipv6: Sequence[str],
    allowed_ipv4: Sequence[str],
    allowed_ipv6: Sequence[str],
) -> str:
    """Builds an isolated idempotent nftables ruleset for `table inet agent_killswitch_net`."""
    lines = [
        f"table inet {NFT_TABLE_NAME}",
        f"delete table inet {NFT_TABLE_NAME}",
        f"table inet {NFT_TABLE_NAME} {{",
        "  chain output {",
        "    type filter hook output priority 0; policy accept;",
        "    # Anti-lockout safeguards (evaluated before any block rule)",
        '    oifname "lo" accept',
        "    ip daddr 127.0.0.0/8 accept",
        "    ip6 daddr ::1 accept",
        "    tcp dport 22 accept",
        "    udp dport 53 accept",
        "    tcp dport 53 accept",
    ]
    if allowed_ipv4:
        lines.append(f"    ip daddr {{ {', '.join(allowed_ipv4)} }} accept")
    if allowed_ipv6:
        lines.append(f"    ip6 daddr {{ {', '.join(allowed_ipv6)} }} accept")
    lines.append("    # Block outbound TCP and UDP 80/443 (HTTP/HTTPS/QUIC) to LLM API provider IPs")
    if blocked_ipv4:
        lines.append(
            f"    ip daddr {{ {', '.join(blocked_ipv4)} }} meta l4proto {{ tcp, udp }} th dport {{ 80, 443 }} reject"
        )
    if blocked_ipv6:
        lines.append(
            f"    ip6 daddr {{ {', '.join(blocked_ipv6)} }} meta l4proto {{ tcp, udp }} th dport {{ 80, 443 }} reject"
        )
    lines.extend(["  }", "}"])
    return "\n".join(lines) + "\n"


def build_iptables_commands(
    *,
    blocked_ipv4: Sequence[str],
    blocked_ipv6: Sequence[str],
    allowed_ipv4: Sequence[str],
    allowed_ipv6: Sequence[str],
) -> tuple[list[list[str]], list[list[str]]]:
    """Builds dedicated `AGENT_KILLSWITCH_OUT` iptables/ip6tables TCP+UDP commands and rollback."""
    apply_cmds: list[list[str]] = []
    rollback_cmds: list[list[str]] = []

    if blocked_ipv4 or not blocked_ipv6:
        apply_cmds.extend(
            [
                ["iptables", "-N", IPTABLES_CHAIN_NAME],
                ["iptables", "-F", IPTABLES_CHAIN_NAME],
                ["iptables", "-A", IPTABLES_CHAIN_NAME, "-o", "lo", "-j", "RETURN"],
                ["iptables", "-A", IPTABLES_CHAIN_NAME, "-d", "127.0.0.0/8", "-j", "RETURN"],
                ["iptables", "-A", IPTABLES_CHAIN_NAME, "-p", "tcp", "--dport", "22", "-j", "RETURN"],
                ["iptables", "-A", IPTABLES_CHAIN_NAME, "-p", "udp", "--dport", "53", "-j", "RETURN"],
                ["iptables", "-A", IPTABLES_CHAIN_NAME, "-p", "tcp", "--dport", "53", "-j", "RETURN"],
            ]
        )
        for ip in allowed_ipv4:
            apply_cmds.append(["iptables", "-A", IPTABLES_CHAIN_NAME, "-d", ip, "-j", "RETURN"])
        for ip in blocked_ipv4:
            apply_cmds.append(
                [
                    "iptables",
                    "-A",
                    IPTABLES_CHAIN_NAME,
                    "-d",
                    ip,
                    "-p",
                    "tcp",
                    "-m",
                    "multiport",
                    "--dports",
                    "80,443",
                    "-j",
                    "REJECT",
                    "--reject-with",
                    "tcp-reset",
                ]
            )
            apply_cmds.append(
                [
                    "iptables",
                    "-A",
                    IPTABLES_CHAIN_NAME,
                    "-d",
                    ip,
                    "-p",
                    "udp",
                    "-m",
                    "multiport",
                    "--dports",
                    "80,443",
                    "-j",
                    "REJECT",
                    "--reject-with",
                    "icmp-port-unreachable",
                ]
            )
        apply_cmds.append(["iptables", "-I", "OUTPUT", "1", "-j", IPTABLES_CHAIN_NAME])
        rollback_cmds.extend(
            [
                ["iptables", "-D", "OUTPUT", "-j", IPTABLES_CHAIN_NAME],
                ["iptables", "-F", IPTABLES_CHAIN_NAME],
                ["iptables", "-X", IPTABLES_CHAIN_NAME],
            ]
        )

    if blocked_ipv6:
        apply_cmds.extend(
            [
                ["ip6tables", "-N", IPTABLES_CHAIN_NAME],
                ["ip6tables", "-F", IPTABLES_CHAIN_NAME],
                ["ip6tables", "-A", IPTABLES_CHAIN_NAME, "-o", "lo", "-j", "RETURN"],
                ["ip6tables", "-A", IPTABLES_CHAIN_NAME, "-d", "::1/128", "-j", "RETURN"],
                ["ip6tables", "-A", IPTABLES_CHAIN_NAME, "-p", "tcp", "--dport", "22", "-j", "RETURN"],
                ["ip6tables", "-A", IPTABLES_CHAIN_NAME, "-p", "udp", "--dport", "53", "-j", "RETURN"],
                ["ip6tables", "-A", IPTABLES_CHAIN_NAME, "-p", "tcp", "--dport", "53", "-j", "RETURN"],
            ]
        )
        for ip in allowed_ipv6:
            apply_cmds.append(["ip6tables", "-A", IPTABLES_CHAIN_NAME, "-d", ip, "-j", "RETURN"])
        for ip in blocked_ipv6:
            apply_cmds.append(
                [
                    "ip6tables",
                    "-A",
                    IPTABLES_CHAIN_NAME,
                    "-d",
                    ip,
                    "-p",
                    "tcp",
                    "-m",
                    "multiport",
                    "--dports",
                    "80,443",
                    "-j",
                    "REJECT",
                    "--reject-with",
                    "tcp-reset",
                ]
            )
            apply_cmds.append(
                [
                    "ip6tables",
                    "-A",
                    IPTABLES_CHAIN_NAME,
                    "-d",
                    ip,
                    "-p",
                    "udp",
                    "-m",
                    "multiport",
                    "--dports",
                    "80,443",
                    "-j",
                    "REJECT",
                    "--reject-with",
                    "icmp6-port-unreachable",
                ]
            )
        apply_cmds.append(["ip6tables", "-I", "OUTPUT", "1", "-j", IPTABLES_CHAIN_NAME])
        rollback_cmds.extend(
            [
                ["ip6tables", "-D", "OUTPUT", "-j", IPTABLES_CHAIN_NAME],
                ["ip6tables", "-F", IPTABLES_CHAIN_NAME],
                ["ip6tables", "-X", IPTABLES_CHAIN_NAME],
            ]
        )

    return apply_cmds, rollback_cmds


def _chunked(items: Sequence[str], size: int) -> list[list[str]]:
    return [list(items[i : i + size]) for i in range(0, len(items), size)]


def _windows_powershell_exe() -> str:
    """Returns `pwsh` when installed, else `powershell`."""
    return "pwsh" if shutil.which("pwsh") else "powershell"


def windows_get_rules_command() -> list[str]:
    """Locale-independent PowerShell command to list active AgentKillswitch_Block_* rules."""
    return [
        _windows_powershell_exe(),
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        (
            f"Get-NetFirewallRule -DisplayName '{WINDOWS_RULE_PREFIX}*' "
            "-ErrorAction SilentlyContinue | Select-Object -ExpandProperty DisplayName"
        ),
    ]


def windows_remove_rules_command() -> list[str]:
    """Locale-independent PowerShell command to remove all AgentKillswitch_Block_* rules."""
    return [
        _windows_powershell_exe(),
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        f"Remove-NetFirewallRule -DisplayName '{WINDOWS_RULE_PREFIX}*' -ErrorAction SilentlyContinue",
    ]


def build_windows_netsh_commands(
    *,
    blocked_ipv4: Sequence[str],
    blocked_ipv6: Sequence[str],
    block_binaries: Sequence[str] | None = None,
) -> tuple[list[list[str]], list[list[str]]]:
    """Builds Windows Firewall TCP+UDP outbound block rules prefixed `AgentKillswitch_Block_`."""
    apply_cmds: list[list[str]] = []

    for idx, chunk in enumerate(_chunked(blocked_ipv4, 40), start=1):
        for proto in ("TCP", "UDP"):
            rule_name = f"{WINDOWS_RULE_PREFIX}IPv4_{proto}_{idx}"
            apply_cmds.append(
                [
                    "netsh",
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    f"name={rule_name}",
                    "dir=out",
                    "action=block",
                    f"protocol={proto}",
                    "remoteport=80,443",
                    f"remoteip={','.join(chunk)}",
                    "enable=yes",
                ]
            )

    for idx, chunk in enumerate(_chunked(blocked_ipv6, 40), start=1):
        for proto in ("TCP", "UDP"):
            rule_name = f"{WINDOWS_RULE_PREFIX}IPv6_{proto}_{idx}"
            apply_cmds.append(
                [
                    "netsh",
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    f"name={rule_name}",
                    "dir=out",
                    "action=block",
                    f"protocol={proto}",
                    "remoteport=80,443",
                    f"remoteip={','.join(chunk)}",
                    "enable=yes",
                ]
            )

    for idx, raw_bin in enumerate(block_binaries or (), start=1):
        clean_bin = raw_bin.strip()
        if not clean_bin or any(ch in clean_bin for ch in ("\r", "\n", '"')):
            raise ValueError(f"Invalid binary path for Windows firewall rule: {raw_bin!r}")
        for proto in ("TCP", "UDP"):
            rule_name = f"{WINDOWS_RULE_PREFIX}Bin_{proto}_{idx}"
            apply_cmds.append(
                [
                    "netsh",
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    f"name={rule_name}",
                    "dir=out",
                    "action=block",
                    f"program={clean_bin}",
                    f"protocol={proto}",
                    "remoteport=80,443",
                    "enable=yes",
                ]
            )

    rollback_cmds = [windows_remove_rules_command()]
    return apply_cmds, rollback_cmds


def parse_windows_rule_names(stdout: str) -> list[str]:
    """Extracts active `AgentKillswitch_Block_*` rule names from PowerShell or netsh output.

    Locale-independent: works directly with PowerShell `Get-NetFirewallRule |
    Select-Object -ExpandProperty DisplayName` bare lines, and also supports
    legacy `Rule Name: ...` output if encountered.
    """
    names: list[str] = []
    seen: set[str] = set()
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        name: str | None = None
        if line.startswith(WINDOWS_RULE_PREFIX) and " " not in line:
            name = line
        else:
            match = _WINDOWS_RULE_LINE_RE.match(raw_line)
            if match:
                name = match.group(1)
        if name and name not in seen:
            seen.add(name)
            names.append(name)
    return names


def build_macos_pf_ruleset(
    *,
    blocked_ipv4: Sequence[str],
    blocked_ipv6: Sequence[str],
    allowed_ipv4: Sequence[str],
    allowed_ipv6: Sequence[str],
) -> str:
    """Builds a dedicated macOS `pf` anchor ruleset for `com.agent-killswitch/cutoff` (TCP + UDP)."""
    all_allowed = [*allowed_ipv4, *allowed_ipv6]
    all_blocked = [*blocked_ipv4, *blocked_ipv6]
    lines = [
        f"# agent-killswitch dedicated pf anchor: {MACOS_PF_ANCHOR}",
        "# Anti-lockout safeguards (evaluated first with quick)",
        "pass out quick on lo0 all",
        "pass out quick to { 127.0.0.0/8, ::1 }",
        "pass out quick proto tcp to any port 22",
        "pass out quick proto { tcp, udp } to any port 53",
    ]
    if all_allowed:
        lines.append(f"table <ak_allow> const {{ {', '.join(all_allowed)} }}")
        lines.append("pass out quick to <ak_allow>")
    if all_blocked:
        lines.append(f"table <ak_block> const {{ {', '.join(all_blocked)} }}")
        lines.append("block return out quick proto { tcp, udp } to <ak_block> port { 80, 443 }")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- Network operations


def _pick_linux_backend(backend: str | None) -> str:
    if backend in ("nftables", "iptables"):
        return backend
    if shutil.which("nft"):
        return "nftables"
    return "iptables"


def net_cut(
    *,
    endpoints_file: str | Path | None = None,
    allow_hosts: Sequence[str] | None = None,
    block_binaries: Sequence[str] | None = None,
    dry_run: bool = False,
    platform_name: str | None = None,
    linux_backend: str | None = None,
    resolver: HostResolver = default_resolver,
    runner: CommandRunner = default_runner,
    elevated: bool | None = None,
) -> NetworkPlan:
    """Builds and (unless `dry_run`) applies OS-level LLM API outbound cutoff rules."""
    plat = detect_platform(platform_name)
    resolved = resolve_endpoint_sets(
        endpoints_file=endpoints_file,
        allow_hosts=allow_hosts,
        resolver=resolver,
    )
    blocked_v4 = resolved["blocked_ipv4"]
    blocked_v6 = resolved["blocked_ipv6"]
    allowed_v4 = resolved["allowed_ipv4"]
    allowed_v6 = resolved["allowed_ipv6"]

    plan = NetworkPlan(
        action="net-cut",
        platform=plat,
        backend="",
        dry_run=dry_run,
        blocked_hosts=resolved["blocked_hosts"],
        allowed_hosts=resolved["allowed_hosts"],
        blocked_ipv4=blocked_v4,
        blocked_ipv6=blocked_v6,
        allowed_ipv4=allowed_v4,
        allowed_ipv6=allowed_v6,
        unresolved_hosts=resolved["unresolved_hosts"],
        blocked_binaries=list(block_binaries or ()),
    )

    if not blocked_v4 and not blocked_v6 and not (plat == "windows" and block_binaries):
        plan.warnings.append("No LLM API IP addresses resolved (offline or DNS unavailable).")

    if plat == "linux":
        backend = _pick_linux_backend(linux_backend)
        plan.backend = backend
        if backend == "nftables":
            plan.ruleset = build_nftables_ruleset(
                blocked_ipv4=blocked_v4,
                blocked_ipv6=blocked_v6,
                allowed_ipv4=allowed_v4,
                allowed_ipv6=allowed_v6,
            )
            plan.commands = [["nft", "-f", "-"]]
            plan.rollback_commands = [["nft", "delete", "table", "inet", NFT_TABLE_NAME]]
        else:
            apply_cmds, rollback_cmds = build_iptables_commands(
                blocked_ipv4=blocked_v4,
                blocked_ipv6=blocked_v6,
                allowed_ipv4=allowed_v4,
                allowed_ipv6=allowed_v6,
            )
            plan.commands = apply_cmds
            plan.rollback_commands = rollback_cmds
    elif plat == "windows":
        plan.backend = "netsh"
        apply_cmds, rollback_cmds = build_windows_netsh_commands(
            blocked_ipv4=blocked_v4,
            blocked_ipv6=blocked_v6,
            block_binaries=block_binaries,
        )
        plan.commands = apply_cmds
        plan.rollback_commands = rollback_cmds
    else:
        plan.backend = "pf"
        plan.ruleset = build_macos_pf_ruleset(
            blocked_ipv4=blocked_v4,
            blocked_ipv6=blocked_v6,
            allowed_ipv4=allowed_v4,
            allowed_ipv6=allowed_v6,
        )
        plan.commands = [["pfctl", "-a", MACOS_PF_ANCHOR, "-f", "-"]]
        plan.rollback_commands = [["pfctl", "-a", MACOS_PF_ANCHOR, "-F", "all"]]
        plan.warnings.append(
            f"Ensure /etc/pf.conf includes `anchor \"{MACOS_PF_ANCHOR}\"` and pf is enabled (`sudo pfctl -e`)."
        )

    if dry_run:
        plan.active = False
        return plan

    priv = is_elevated(plat) if elevated is None else elevated
    if not priv:
        plan.ok = False
        plan.error = (
            "Elevation required to apply OS firewall rules. "
            + (
                "Re-run from an elevated PowerShell 7 (Run as Administrator)."
                if plat == "windows"
                else "Re-run with sudo (or preview safely with --dry-run)."
            )
        )
        return plan

    if not blocked_v4 and not blocked_v6 and not (plat == "windows" and block_binaries):
        plan.ok = False
        plan.error = "Refusing to apply empty cutoff rule set: no LLM endpoints resolved to IPs."
        return plan

    if plat == "linux" and plan.backend == "nftables":
        res = runner(plan.commands[0], plan.ruleset)
        if res.returncode != 0:
            plan.ok = False
            plan.error = f"nft failed (rc={res.returncode}): {res.stderr.strip()}"
            return plan
        plan.active = True
        return plan

    if plat == "linux" and plan.backend == "iptables":
        for cmd in plan.commands:
            if len(cmd) >= 3 and cmd[1] == "-N":
                runner(cmd, None)  # ignore if chain already exists
                continue
            if len(cmd) >= 4 and cmd[1] == "-I" and cmd[2] == "OUTPUT":
                check = runner([cmd[0], "-C", "OUTPUT", "-j", IPTABLES_CHAIN_NAME], None)
                if check.returncode == 0:
                    continue
            res = runner(cmd, None)
            if res.returncode != 0:
                plan.ok = False
                plan.error = f"{' '.join(cmd)} failed (rc={res.returncode}): {res.stderr.strip()}"
                return plan
        plan.active = True
        return plan

    if plat == "windows":
        runner(windows_remove_rules_command(), None)
        for cmd in plan.commands:
            res = runner(cmd, None)
            if res.returncode != 0:
                plan.ok = False
                plan.error = f"netsh failed (rc={res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
                return plan
        plan.active = True
        return plan

    # macOS pf
    res = runner(plan.commands[0], plan.ruleset)
    if res.returncode != 0:
        plan.ok = False
        plan.error = f"pfctl failed (rc={res.returncode}): {res.stderr.strip()}"
        return plan
    # Best-effort kill existing states to blocked LLM endpoints so active streams sever immediately
    for ip in (*blocked_v4, *blocked_v6):
        runner(["pfctl", "-k", ip], None)
    plan.active = True
    return plan


def net_restore(
    *,
    dry_run: bool = False,
    platform_name: str | None = None,
    linux_backend: str | None = None,
    runner: CommandRunner = default_runner,
    elevated: bool | None = None,
) -> NetworkPlan:
    """Atomically removes agent-killswitch OS firewall cutoff rules."""
    plat = detect_platform(platform_name)
    plan = NetworkPlan(action="net-restore", platform=plat, backend="", dry_run=dry_run)

    if plat == "linux":
        backend = _pick_linux_backend(linux_backend)
        plan.backend = backend
        if backend == "nftables":
            plan.commands = [["nft", "delete", "table", "inet", NFT_TABLE_NAME]]
        else:
            plan.commands = [
                ["iptables", "-D", "OUTPUT", "-j", IPTABLES_CHAIN_NAME],
                ["iptables", "-F", IPTABLES_CHAIN_NAME],
                ["iptables", "-X", IPTABLES_CHAIN_NAME],
                ["ip6tables", "-D", "OUTPUT", "-j", IPTABLES_CHAIN_NAME],
                ["ip6tables", "-F", IPTABLES_CHAIN_NAME],
                ["ip6tables", "-X", IPTABLES_CHAIN_NAME],
            ]
    elif plat == "windows":
        plan.backend = "powershell-netfirewall"
        status = net_status(platform_name="windows", runner=runner)
        plan.active_rules = status.active_rules
        plan.commands = [windows_remove_rules_command()]
        if not status.active_rules:
            plan.warnings.append(f"No active {WINDOWS_RULE_PREFIX}* rules detected.")
    else:
        plan.backend = "pf"
        plan.commands = [["pfctl", "-a", MACOS_PF_ANCHOR, "-F", "all"]]

    if dry_run:
        return plan

    priv = is_elevated(plat) if elevated is None else elevated
    if not priv:
        plan.ok = False
        plan.error = (
            "Elevation required to remove OS firewall rules. "
            + (
                "Re-run from an elevated PowerShell 7 (Run as Administrator)."
                if plat == "windows"
                else "Re-run with sudo."
            )
        )
        return plan

    if plat == "linux":
        if plan.backend == "nftables":
            res = runner(plan.commands[0], None)
            if res.returncode != 0 and "no such file or directory" not in res.stderr.lower():
                plan.ok = False
                plan.error = f"nft delete failed (rc={res.returncode}): {res.stderr.strip()}"
                return plan
        else:
            for cmd in plan.commands:
                runner(cmd, None)  # best-effort cleanup of v4/v6 chains
        plan.active = False
        return plan

    if plat == "windows":
        res = runner(plan.commands[0], None)
        if res.returncode != 0:
            plan.ok = False
            plan.error = (
                f"Remove-NetFirewallRule failed (rc={res.returncode}): "
                f"{res.stderr.strip() or res.stdout.strip()}"
            )
            return plan
        plan.active = False
        return plan

    # macOS pf
    res = runner(plan.commands[0], None)
    if res.returncode != 0:
        plan.ok = False
        plan.error = f"pfctl flush failed (rc={res.returncode}): {res.stderr.strip()}"
        return plan
    plan.active = False
    return plan


def net_status(
    *,
    platform_name: str | None = None,
    linux_backend: str | None = None,
    runner: CommandRunner = default_runner,
) -> NetworkPlan:
    """Read-only inspection of whether OS network cutoff rules are active (strictly zero-write)."""
    plat = detect_platform(platform_name)
    plan = NetworkPlan(action="net-status", platform=plat, backend="", dry_run=True)

    if plat == "linux":
        backend = _pick_linux_backend(linux_backend)
        plan.backend = backend
        if backend == "nftables":
            cmd = ["nft", "list", "table", "inet", NFT_TABLE_NAME]
            plan.commands = [cmd]
            res = runner(cmd, None)
            plan.active = res.returncode == 0 and NFT_TABLE_NAME in res.stdout
            if plan.active:
                plan.ruleset = res.stdout
                plan.active_rules = [line.strip() for line in res.stdout.splitlines() if "reject" in line]
        else:
            cmd = ["iptables", "-L", IPTABLES_CHAIN_NAME, "-n"]
            plan.commands = [cmd]
            res = runner(cmd, None)
            plan.active = res.returncode == 0 and IPTABLES_CHAIN_NAME in res.stdout
            if plan.active:
                plan.ruleset = res.stdout
                plan.active_rules = [line.strip() for line in res.stdout.splitlines() if "REJECT" in line]
        return plan

    if plat == "windows":
        plan.backend = "powershell-netfirewall"
        cmd = windows_get_rules_command()
        plan.commands = [cmd]
        res = runner(cmd, None)
        rules = parse_windows_rule_names(res.stdout) if res.returncode == 0 else []
        plan.active_rules = rules
        plan.active = len(rules) > 0
        return plan

    # macOS pf
    plan.backend = "pf"
    cmd = ["pfctl", "-a", MACOS_PF_ANCHOR, "-sr"]
    plan.commands = [cmd]
    res = runner(cmd, None)
    rules = [line.strip() for line in res.stdout.splitlines() if line.strip() and not line.strip().startswith("#")]
    plan.active_rules = rules
    plan.active = res.returncode == 0 and any("block" in r for r in rules)
    return plan


# --------------------------------------------------------------------------- Process freeze & thaw


def _read_linux_process_table(proc_root: str = "/proc") -> list[ProcessRecord]:
    root = Path(proc_root)
    records: list[ProcessRecord] = []
    try:
        entries = list(root.iterdir())
    except OSError:
        return []
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        stat = ancestry._linux_stat(root, pid)
        if stat is None:
            continue
        ppid = stat[0]
        try:
            comm = (entry / "comm").read_bytes().decode("utf-8", "replace").strip()
        except OSError:
            comm = ""
        try:
            raw_cmd = (entry / "cmdline").read_bytes()
            argv = [p.decode("utf-8", "replace") for p in raw_cmd.split(b"\0") if p]
        except OSError:
            argv = []
        try:
            exe = os.readlink(entry / "exe").removesuffix(" (deleted)")
        except OSError:
            exe = ""
        name = ancestry._posix_name(os.path.basename(exe) if exe else comm)
        cmdline = " ".join(argv) if argv else (exe or comm)
        records.append(ProcessRecord(pid=pid, ppid=ppid, name=name, cmdline=cmdline))
    return records


def _read_macos_process_table(runner: CommandRunner = default_runner) -> list[ProcessRecord]:
    res = runner(["/bin/ps", "-axo", "pid=,ppid=,comm=,args="], None)
    if res.returncode != 0:
        return []
    records: list[ProcessRecord] = []
    for line in res.stdout.splitlines():
        parts = line.strip().split(None, 3)
        if len(parts) < 3 or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        pid, ppid = int(parts[0]), int(parts[1])
        comm = parts[2]
        args_str = parts[3] if len(parts) > 3 else comm
        name = ancestry._posix_name(os.path.basename(comm.rstrip("/")))
        records.append(ProcessRecord(pid=pid, ppid=ppid, name=name, cmdline=args_str))
    return records


def _read_windows_process_table() -> list[ProcessRecord]:
    if os.name != "nt":
        return []
    try:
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

        h_snap = ctypes.windll.kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
        if h_snap == -1:
            return []
        pe = _ProcessEntry32()
        pe.dwSize = ctypes.sizeof(_ProcessEntry32)
        records: list[ProcessRecord] = []
        try:
            if ctypes.windll.kernel32.Process32First(h_snap, ctypes.byref(pe)):
                while True:
                    name = pe.szExeFile.decode("ansi", errors="ignore").lower()
                    records.append(
                        ProcessRecord(
                            pid=int(pe.th32ProcessID),
                            ppid=int(pe.th32ParentProcessID),
                            name=name,
                            cmdline=name,
                        )
                    )
                    if not ctypes.windll.kernel32.Process32Next(h_snap, ctypes.byref(pe)):
                        break
        finally:
            ctypes.windll.kernel32.CloseHandle(h_snap)
        return records
    except (OSError, AttributeError, ValueError):
        return []


def list_processes(
    *,
    platform_name: str | None = None,
    runner: CommandRunner = default_runner,
) -> list[ProcessRecord]:
    """Lists running OS processes as normalized `ProcessRecord` entries."""
    plat = detect_platform(platform_name)
    if plat == "windows":
        return _read_windows_process_table()
    if plat == "macos":
        return _read_macos_process_table(runner=runner)
    return _read_linux_process_table()


def _ancestor_pids(records: Sequence[ProcessRecord], start_pid: int) -> set[int]:
    ppid_map = {rec.pid: rec.ppid for rec in records}
    protected: set[int] = set()
    pid = start_pid
    while pid > 0 and pid not in protected and len(protected) < 128:
        protected.add(pid)
        pid = ppid_map.get(pid, 0)
    return protected


def _classify_process_vendor(rec: ProcessRecord) -> str | None:
    """Returns canonical LLM vendor for a process, matching executable/script names only.

    Never substring-matches arbitrary CLI arguments (so `vim claude.md` or
    `grep cursor notes.txt` will NEVER be mistaken for an AI agent).
    """
    norm_name = rec.name.lower().strip()
    if norm_name in _PROTECTED_PROCESS_NAMES:
        return None
    if "killswitch" in norm_name:
        return None

    try:
        argv = shlex.split(rec.cmdline) if rec.cmdline else []
    except ValueError:
        argv = rec.cmdline.split()

    if norm_name in ancestry.POSIX_INTERPRETERS or norm_name in {
        "python.exe",
        "py.exe",
        "node.exe",
        "bun.exe",
        "deno.exe",
    }:
        interp = norm_name.removesuffix(".exe")
        if interp == "py":
            interp = "python"
        script = ancestry._interpreter_script(interp, argv) if argv and interp in ancestry.POSIX_INTERPRETERS else ""
        if not script:
            return None
        lower_script = script.lower()
        if "killswitch" in lower_script or "pytest" in lower_script or "unittest" in lower_script:
            return None
        return ancestry.match_llm_marker(lower_script, [os.path.basename(lower_script.replace("\\", "/"))])

    # Non-interpreter executable: inspect ONLY executable basename(s) and macOS .app bundle name.
    candidates: list[str] = [norm_name]
    exact_names: list[str] = [norm_name]
    if argv:
        argv0_norm = argv[0].replace("\\", "/").rstrip("/")
        exe_base = os.path.basename(argv0_norm).lower()
        if exe_base and "killswitch" in exe_base:
            return None
        if exe_base and exe_base not in exact_names:
            exact_names.append(exe_base)
            candidates.append(exe_base)
        for segment in argv0_norm.split("/"):
            if segment.lower().endswith(".app"):
                candidates.append(segment.lower())
    return ancestry.match_llm_marker(" ".join(candidates), exact_names)


def find_agent_processes(
    *,
    vendor_filter: str | None = None,
    process_table: Sequence[ProcessRecord] | None = None,
    current_pid: int | None = None,
    platform_name: str | None = None,
    runner: CommandRunner = default_runner,
) -> list[ProcessRecord]:
    """Finds running AI agent processes (and POSIX descendants), excluding self & owner ancestors."""
    clean_vendor: str | None = None
    if vendor_filter is not None and vendor_filter.strip():
        clean_vendor = vendor_filter.strip().lower()
        if not _VENDOR_NAME_RE.fullmatch(clean_vendor):
            raise ValueError(f"Invalid vendor name {vendor_filter!r}")

    plat = detect_platform(platform_name)
    records = (
        list(process_table)
        if process_table is not None
        else list_processes(platform_name=plat, runner=runner)
    )
    self_pid = os.getpid() if current_pid is None else current_pid
    protected_pids = _ancestor_pids(records, self_pid) | {0, 1, self_pid}

    roots: list[ProcessRecord] = []
    matched_pids: set[int] = set()
    for rec in records:
        if rec.pid in protected_pids:
            continue
        vendor = _classify_process_vendor(rec)
        if not vendor:
            continue
        if clean_vendor and vendor != clean_vendor:
            continue
        roots.append(
            ProcessRecord(
                pid=rec.pid,
                ppid=rec.ppid,
                name=rec.name,
                cmdline=rec.cmdline,
                vendor=vendor,
            )
        )
        matched_pids.add(rec.pid)

    matched: list[ProcessRecord] = list(roots)

    # On POSIX, also include child/descendant processes spawned by matched agents
    # so freezing an agent halts its active subshells/builds too.
    if plat != "windows" and roots:
        children_by_ppid: dict[int, list[ProcessRecord]] = {}
        for rec in records:
            children_by_ppid.setdefault(rec.ppid, []).append(rec)
        queue: list[tuple[int, str]] = [(r.pid, r.vendor) for r in roots]
        while queue:
            parent_pid, parent_vendor = queue.pop(0)
            for child in children_by_ppid.get(parent_pid, ()):
                if child.pid in protected_pids or child.pid in matched_pids:
                    continue
                matched_pids.add(child.pid)
                matched.append(
                    ProcessRecord(
                        pid=child.pid,
                        ppid=child.ppid,
                        name=child.name,
                        cmdline=child.cmdline,
                        vendor=parent_vendor,
                    )
                )
                queue.append((child.pid, parent_vendor))

    return sorted(matched, key=lambda r: (r.vendor, r.pid))


def freeze_or_thaw_agents(
    *,
    thaw: bool,
    vendor_filter: str | None = None,
    dry_run: bool = False,
    platform_name: str | None = None,
    process_table: Sequence[ProcessRecord] | None = None,
    current_pid: int | None = None,
    signaler: SignalSender | None = None,
    runner: CommandRunner = default_runner,
) -> dict[str, Any]:
    """Freezes (`SIGSTOP`) or resumes (`SIGCONT`) running AI agent processes."""
    plat = detect_platform(platform_name)
    action = "thaw" if thaw else "freeze"
    targets = find_agent_processes(
        vendor_filter=vendor_filter,
        process_table=process_table,
        current_pid=current_pid,
        platform_name=plat,
        runner=runner,
    )

    if plat == "windows":
        safe_commands = [
            f"pssuspend {'-r ' if thaw else ''}{rec.pid}  # {rec.vendor} ({rec.name})"
            for rec in targets
        ]
        note = (
            "Windows does not expose POSIX SIGSTOP/SIGCONT in Python stdlib (live freeze/thaw unsupported). "
            "Use Sysinternals `pssuspend` (`pssuspend <pid>` / `pssuspend -r <pid>`) "
            "or `Stop-Process -Id <pid>` from an interactive owner PowerShell 7 shell."
        )
        return {
            "action": action,
            "platform": plat,
            "supported": False,
            "dry_run": dry_run,
            "ok": bool(dry_run),
            "signal": "WINDOWS_PLAN_ONLY",
            "vendor_filter": vendor_filter,
            "matched": [rec.to_dict() for rec in targets],
            "affected": [],
            "failed": [],
            "safe_plan_commands": safe_commands,
            "note": note,
        }

    sig_name = "SIGCONT" if thaw else "SIGSTOP"
    sig_num = getattr(signal, sig_name, 18 if thaw else 19)
    send = signaler or os.kill

    affected: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    for rec in targets:
        if dry_run:
            affected.append({**rec.to_dict(), "status": f"would_{action}"})
            continue
        try:
            send(rec.pid, sig_num)
            affected.append({**rec.to_dict(), "status": "thawed" if thaw else "frozen"})
        except OSError as exc:
            failed.append({**rec.to_dict(), "error": str(exc)})

    return {
        "action": action,
        "platform": plat,
        "supported": True,
        "dry_run": dry_run,
        "ok": len(failed) == 0,
        "signal": sig_name,
        "vendor_filter": vendor_filter,
        "matched": [rec.to_dict() for rec in targets],
        "affected": affected,
        "failed": failed,
    }


# --------------------------------------------------------------------------- OS-level ACL hardening


def default_hardened_state_path(platform_name: str | None = None) -> str:
    """Returns the default system-owned hardened state path for the target OS."""
    plat = detect_platform(platform_name)
    if plat == "windows":
        return r"C:\ProgramData\agent-killswitch\state.json"
    return "/etc/agent-killswitch/state.json"


def build_harden_plan(
    state_file: str | Path | None = None,
    *,
    platform_name: str | None = None,
) -> dict[str, Any]:
    """Builds OS-level read-only ACL hardening commands and rollback commands.

    Defaults to a system-owned directory (`/etc/agent-killswitch/state.json` on
    POSIX, `C:\\ProgramData\\agent-killswitch\\state.json` on Windows) so same-user
    agents cannot bypass ACLs via `mv ~/.agent-killswitch` and user audit logging
    in `~/.agent-killswitch/audit.jsonl` stays writable.
    """
    plat = detect_platform(platform_name)
    resolved_target = (
        state_file
        if state_file is not None and str(state_file).strip()
        else default_hardened_state_path(plat)
    )
    sf: PurePosixPath | PureWindowsPath = (
        PureWindowsPath(resolved_target) if plat == "windows" else PurePosixPath(resolved_target)
    )
    sd = sf.parent
    sf_str = str(sf)
    sd_str = str(sd)
    warnings: list[str] = []

    if ".agent-killswitch" in sf_str.lower():
        warnings.append(
            "Hardening inside a user-owned home directory can be bypassed by renaming the parent "
            "folder (`mv ~/.agent-killswitch`) and may block audit.jsonl writes. Prefer "
            f"`{default_hardened_state_path(plat)}`."
        )

    if plat == "windows":
        # Universal locale-independent well-known Windows SIDs:
        # *S-1-5-32-544 = Administrators, *S-1-5-18 = SYSTEM, *S-1-5-32-545 = Users
        commands = [
            [
                "icacls",
                sd_str,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-32-544:(OI)(CI)F",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-545:(OI)(CI)RX",
            ],
            [
                "icacls",
                sf_str,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-32-544:F",
                "*S-1-5-18:F",
                "*S-1-5-32-545:RX",
            ],
        ]
        rollback = [
            ["icacls", sd_str, "/inheritance:e"],
            ["icacls", sf_str, "/inheritance:e"],
        ]
    else:
        owner_group = "root:wheel" if plat == "macos" else "root:root"
        commands = [
            ["chown", owner_group, sd_str],
            ["chmod", "0755", sd_str],
            ["chown", owner_group, sf_str],
            ["chmod", "0644", sf_str],
        ]
        user = os.environ.get("SUDO_USER") or os.environ.get("USER") or "<your-user>"
        rollback = [
            ["chown", "-R", user, sd_str],
            ["chmod", "0755", sd_str],
            ["chmod", "0644", sf_str],
        ]

    return {
        "action": "harden",
        "platform": plat,
        "state_dir": sd_str,
        "state_file": sf_str,
        "commands": commands,
        "rollback_commands": rollback,
        "warnings": warnings,
    }


def harden_state(
    state_file: str | Path | None = None,
    *,
    dry_run: bool = False,
    platform_name: str | None = None,
    runner: CommandRunner = default_runner,
    elevated: bool | None = None,
) -> dict[str, Any]:
    """Applies OS-level read-only ACL hardening on the state directory and `state.json`."""
    plan = build_harden_plan(state_file, platform_name=platform_name)
    plat = plan["platform"]
    plan["dry_run"] = dry_run
    plan["ok"] = True
    plan["error"] = None

    if dry_run:
        return plan

    priv = is_elevated(plat) if elevated is None else elevated
    if not priv:
        plan["ok"] = False
        plan["error"] = (
            "Elevation required to harden state ACLs. "
            + (
                f'Re-run from an elevated PowerShell 7: agent-killswitch harden --state "{plan["state_file"]}"'
                if plat == "windows"
                else f'Re-run with sudo: sudo agent-killswitch harden --state "{plan["state_file"]}"'
            )
        )
        return plan

    sf = Path(plan["state_file"])
    sd = sf.parent
    sd.mkdir(parents=True, exist_ok=True)

    for cmd in plan["commands"]:
        # Skip file-level ACL command if state.json does not exist yet
        if plan["state_file"] in cmd and not sf.exists():
            continue
        res = runner(cmd, None)
        if res.returncode != 0:
            plan["ok"] = False
            plan["error"] = f"{' '.join(cmd)} failed (rc={res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
            return plan

    return plan
