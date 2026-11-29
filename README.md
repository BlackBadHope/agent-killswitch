# agent-killswitch

[![CI](https://github.com/BlackBadHope/agent-killswitch/actions/workflows/ci.yml/badge.svg)](https://github.com/BlackBadHope/agent-killswitch/actions/workflows/ci.yml)

**An OS process-tree emergency killswitch for autonomous AI coding agents** (Claude Code, Codex CLI, Cursor, Antigravity, Aider, Copilot, Windsurf, Gemini CLI, Grok).

- **Zero runtime dependencies** — pure Python 3.10+ standard library.
- **Tighten-only for agents, owner-only restore:** any agent or script can hit `panic`, `net-cut`, `freeze`, or disable a vendor/scope, but `resume`, `on`, `scope-on`, `net-restore`, `thaw`, and `uninstall-hooks` walk the OS process tree and **refuse (exit `3`)** whenever an LLM ancestor or orphaned shell is detected.
- **1-Command Hook Auto-Installer:** `agent-killswitch install-hooks --all` safely patches Claude Code, Codex CLI, Cursor, and Antigravity/Gemini CLI with timestamped `.bak` backups, preserving unrelated hooks and staying idempotent on re-run.
- **Absolute OS Killswitch:** `agent-killswitch panic --network --freeze` combines `state.json` Master Panic, kernel-level outbound LLM API firewall cutoff (`nftables`/`iptables`/`netsh`/`pf`) with anti-lockout rules, and POSIX `SIGSTOP` process freeze — plus `agent-killswitch harden` for OS-level read-only state ACLs.
- **Cross-platform:** Windows (`CreateToolhelp32Snapshot` + Git MSYS bridge + `GetExtendedTcpTable` + `netsh`/`icacls`), Linux (`/proc` with PID-reuse validation + `/proc/net/tcp` + `nftables`/`iptables`), and macOS (`ps` + `lsof` + `pf`).
- **Fail-closed:** corrupt or unreadable state defaults to Master Panic active.

---

## Threat Model: User-Level vs Elevated-Privilege Enforcement

Security tools lose trust when they claim magic. Here is what each layer of `agent-killswitch` enforces — and where its boundary is:

| Layer | Privilege Required | What It Stops | Boundary / Bypass |
| :--- | :--- | :--- | :--- |
| **1. Hooks & Process Ancestry** (`install-hooks`, `check`, `panic`, `resume`) | None (normal user) | Accidental tool calls, prompt-injected deploys/pushes, and agents trying to `resume` or `on` themselves via subprocesses or detached shells | A rogue same-user process that ignores hooks can overwrite a user-writable `state.json` or call LLM APIs directly |
| **2. OS State ACL Hardening** (`harden`) | Root / Administrator (once) | Same-user rogue agent editing, truncating, or deleting `state.json` (`root:root 0755/0644` on POSIX; Administrators/SYSTEM full + Users read-only via `icacls` on Windows) | Does not stop an agent from ignoring hook wrappers if it executes tools outside hooked paths |
| **3. Absolute OS Cutoff** (`net-cut`, `freeze`, `panic --network --freeze`) | Root / Administrator for firewall; same user for POSIX `SIGSTOP` | Even if a same-user rogue agent ignores hooks completely, outbound TCP 80/443 to LLM API providers is rejected at the OS firewall and running agent processes are frozen (`SIGSTOP`) | Requires elevation to apply/remove firewall rules; Windows process suspension uses a documented safe plan (`pssuspend` / `Stop-Process`) rather than undocumented syscalls |
| **4. Root / Admin Compromised Host** | External control plane | Nothing local can contain an attacker who already owns `root` / `SYSTEM` | Pair with an external **Cloud Control Plane** (tamper-evident SHA-256 Cloud Witness and server-side API key revocation) |

### Process-Ancestry Caller Detection Details

- **Windows:** walks Win32 `CreateToolhelp32Snapshot`, bridges Git/MSYS `fork/exec` chains via `ps.exe`, and detects browser clients on `127.0.0.1` via `GetExtendedTcpTable`. Orphaned shells (`Start-Process pwsh` whose parent exited) fail closed as `unknown_llm`.
- **Linux:** walks `/proc/<pid>/stat`, `exe`, `comm`, and `cmdline` up to PID `1`, checks start times against PID reuse, and re-validates the full chain on a second pass. Detached `tmux`/`screen` shells and non-interactive SSH commands fail closed as `unknown_llm`; interactive human SSH logins (`sshd`/`sshd-session` + `SSH_TTY` + live TTY) are recognized as `owner`.
- **macOS:** walks `/bin/ps -axo pid=,ppid=,comm=` up to `launchd` (PID `1`) and resolves loopback dashboard peers via `/usr/sbin/lsof` (no `sudo` required). *Note: CLI & loopback peer checks are verified on GitHub Actions `macos-latest` (Apple Silicon); desktop `.app` bundle markers (`Claude.app`, `Cursor.app`) are marked experimental — PRs welcome.*

---

## 60-Second Install

```bash
git clone https://github.com/BlackBadHope/agent-killswitch
cd agent-killswitch
python -m pip install --no-deps .
agent-killswitch status
```

Or run directly with zero installation:

```bash
python killswitch.py status
```

---

## Core Commands

```bash
# Inspect state and see how your current shell is classified
agent-killswitch status
agent-killswitch status --json

# MASTER RED BUTTON: immediately block all AI agents
agent-killswitch panic --reason "unexpected prod diff"

# Disable one vendor or one action scope
agent-killswitch off claude --reason "investigating loop"
agent-killswitch scope-off deploy

# Gate any script, hook, or deploy wrapper (exit 0 allowed, exit 3 refused)
agent-killswitch check --action deploy --target prod-api

# Restore access (MUST be run by the human owner in an interactive shell or browser)
agent-killswitch resume
agent-killswitch on claude

# Launch the localhost-only Web UI dashboard (Same-Origin + peer-PID verified)
agent-killswitch serve --port 8787
```

---

## 1-Command Hook Auto-Installer (`install-hooks` / `uninstall-hooks`)

Wire all supported AI coding agents in one command without hand-editing JSON:

```bash
# Preview changes safely (zero writes, zero backups created)
agent-killswitch install-hooks --all --dry-run

# Install PreToolUse / shell hooks across Claude Code, Codex CLI, Cursor, and Antigravity
agent-killswitch install-hooks --all

# Or target specific clients with a custom hardened state file
agent-killswitch install-hooks --claude --cursor --state /etc/agent-killswitch/state.json

# Cleanly remove ONLY agent-killswitch entries (owner-only, preserves all other hooks)
agent-killswitch uninstall-hooks --all
```

| Target Flag | Client | Config Path | Hook Entry Managed |
| :--- | :--- | :--- | :--- |
| `--claude` | Claude Code | `~/.claude/settings.json` | `hooks.PreToolUse` (`agent-killswitch check`) |
| `--antigravity` | Antigravity / Gemini CLI | `~/.gemini/settings.json` | `hooks.PreToolUse` (`agent-killswitch check`) |
| `--cursor` | Cursor | `~/.cursor/hooks.json` | `hooks.beforeShellExecution` + `hooks.PreToolUse` |
| `--codex` | Codex CLI | `~/.codex/hooks.json` | `hooks.PreToolUse` (`agent-killswitch check`) |

Safety guarantees:
- Creates a timestamped `.bak` copy next to any existing file before patching.
- Preserves all unrelated settings, permissions, and user hooks.
- Idempotent on re-run (unchanged configs are not rewritten and do not create extra backups).
- Honors `HOME` on all OSes plus `--home DIR` for hermetic testing.
- `uninstall-hooks` is **owner-only** (`exit 3` if invoked by an LLM agent).

---

## Absolute Killswitch (OS Network Cutoff + ACL + Freeze)

When cooperative hooks are not enough — e.g., a runaway same-user agent ignores hooks or tries to tamper with `state.json` — escalate to OS-level enforcement:

```bash
# 1-command ABSOLUTE KILLSWITCH: Master Panic + OS LLM API firewall cutoff + POSIX SIGSTOP freeze
sudo agent-killswitch panic --network --freeze --reason "runaway agent loop"

# Inspect whether OS network cutoff rules are active (strictly zero-write)
agent-killswitch net-status --json

# Preview any OS cutoff, ACL hardening, or freeze plan safely before applying
agent-killswitch net-cut --dry-run
agent-killswitch freeze --dry-run
agent-killswitch harden --state /etc/agent-killswitch/state.json --dry-run

# Owner-only full restore (refuses with exit 3 if called by any LLM agent!)
sudo agent-killswitch resume --network --thaw
```

### OS Network Cutoff (`net-cut` / `net-restore` / `net-status`)

Blocks outbound TCP `80`/`443` to known LLM API providers (`api.anthropic.com`, `api.openai.com`, `generativelanguage.googleapis.com`, `cloudcode-pa.googleapis.com`, `api.cursor.sh`, `api.githubcopilot.com`, `openrouter.ai`, `api.x.ai`, `api.mistral.ai`, `api.deepseek.com`) plus any extra hosts in `--endpoints-file PATH`:

- **Linux:** applies an isolated `nftables` table `inet agent_killswitch_net` (with dedicated `iptables`/`ip6tables` chain `AGENT_KILLSWITCH_OUT` fallback).
- **Windows:** adds Windows Firewall outbound block rules prefixed `AgentKillswitch_Block_` via `netsh advfirewall` (plus optional `--block-binaries PATH` for agent executables).
- **macOS:** loads a dedicated `pf` anchor `com.agent-killswitch/cutoff` (`pfctl -a com.agent-killswitch/cutoff`).
- **Anti-Lockout Guarantee:** loopback (`127.0.0.0/8`, `::1`), SSH (`TCP 22`), DNS (`UDP/TCP 53`), `integrity.subnet.zp.ua`, and any `--allow-host HOST` are **ALWAYS** explicitly allowed and stripped from block sets so operators never lock themselves out.
- **`net-restore` is OWNER-ONLY:** fails closed (`exit 3`) if invoked by any LLM agent.

### Process Freeze & Thaw (`freeze` / `thaw`)

```bash
# Freeze all running AI agent processes (or filter with --vendor claude)
agent-killswitch freeze --vendor claude

# Resume frozen agent processes (OWNER-ONLY — exit 3 for LLM callers)
agent-killswitch thaw --vendor claude
```

- Automatically excludes the current process, parent shells, owner terminals, browsers, and `sshd` so you never freeze your own session.
- Sends POSIX `SIGSTOP`/`SIGCONT` on Linux and macOS; on Windows, emits a documented safe plan (`pssuspend <pid>` / `pssuspend -r <pid>` or `Stop-Process`) rather than calling undocumented kernel syscalls.

### OS-Level State ACL Hardening (`harden`)

```bash
# Linux / macOS: sets root:root (or root:wheel) 0755/0644 on state dir & state.json
sudo agent-killswitch harden --state /etc/agent-killswitch/state.json

# Windows (elevated pwsh 7): icacls Administrators/SYSTEM full control, Users read-only
agent-killswitch harden --state "C:\ProgramData\agent-killswitch\state.json"
```

---

## Integration Examples

### 1. Claude Code `PreToolUse` Hook

Add a pre-tool hook that blocks shell/write tools whenever Master Panic or `claude` is switched off:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit",
        "hooks": [
          {
            "type": "command",
            "command": "agent-killswitch check --action deploy"
          }
        ]
      }
    ]
  }
}
```

### 2. OpenSSH `Match exec` Gate

Block AI agents from opening SSH sessions to production hosts while keeping human interactive SSH untouched (`--match-blocked` exits `0` when blocked so OpenSSH applies the block rule):

```sshconfig
Match host prod-* exec "agent-killswitch check --action ssh --target %h --match-blocked"
    ProxyCommand /bin/false
```

### 3. Python Wrapper Helper

```python
from agent_killswitch import check_or_refuse

check_or_refuse(action="secrets", target="prod-db-password")
```

---

## Troubleshooting & Clean Uninstall

### 1. Ubuntu / Debian 24.04: `error: externally-managed-environment` (PEP 668)

Modern Debian/Ubuntu protects system Python under PEP 668. Never pass `--break-system-packages` — pick either clean option:

```bash
# Option A: Zero-install direct run (pure Python 3.10+ stdlib)
python3 killswitch.py status

# Option B: Isolated virtual environment (zero external deps)
python3 -m venv .venv
.venv/bin/python -m pip install --no-deps .
.venv/bin/agent-killswitch status
```

### 2. Windows PowerShell 7 (`pwsh 7`) & State File ACL Hardening

- **Use PowerShell 7 (`pwsh 7`), not legacy Windows PowerShell 5.1**, when wiring `PreToolUse` or session hooks to avoid UTF-8 BOM and argument-quoting drift.
- **Hardening `~/.agent-killswitch/state.json` against same-user tampering:** store the state file in an Administrator/root-owned directory that your everyday developer user can read (`agent-killswitch check`) but not overwrite, and point hooks to it via `AGENT_KILLSWITCH_STATE`:

```powershell
# Windows (elevated pwsh 7 — Administrators write, developer user read-only)
New-Item -ItemType Directory -Force "C:\ProgramData\agent-killswitch" | Out-Null
icacls "C:\ProgramData\agent-killswitch" /inheritance:r /grant:r "BUILTIN\Administrators:(OI)(CI)F" "BUILTIN\Users:(OI)(CI)RX"
```

```bash
# Linux / macOS (root writes, developer user read-only)
sudo install -d -m 0755 /etc/agent-killswitch
sudo AGENT_KILLSWITCH_STATE=/etc/agent-killswitch/state.json agent-killswitch status
```

### 3. Interactive SSH Sessions vs Non-Interactive `ssh host "cmd"`

On Linux/macOS servers accessed via SSH (including Ubuntu 25.04+/26.04 OpenSSH 9.8+ `sshd-session`):

- **Interactive human SSH login** (`ssh user@server` with an allocated PTY: `SSH_TTY` set, `stdin.isatty() == True`, and no LLM ancestor/env) is recognized as `owner` so you can run `resume`, `on`, and `scope-on`.
- **Non-interactive remote SSH commands** (`ssh -o BatchMode=yes server "agent-killswitch resume"`, piped stdin, or missing `SSH_TTY`) fail **closed** as `unknown_llm` (`exit 3`) by design so remote agents cannot restore access over SSH.

### 4. Corrupt `state.json` Fail-Closed Behavior

If `state.json` is truncated or contains invalid JSON, `agent-killswitch` fails **closed** (Master Panic active, exit `3`) by design. From an interactive human owner shell (no LLM ancestor), inspect or recreate the file:

```bash
rm -f ~/.agent-killswitch/state.json
python3 killswitch.py status
```

### 5. Clean Uninstall / Reset-to-Zero

`agent-killswitch` installs no background daemons, services, or kernel drivers. To remove it completely and reset to zero:

```bash
# Linux / macOS
python3 -m pip uninstall -y agent-killswitch 2>/dev/null || true
rm -rf ~/.agent-killswitch
```

```powershell
# Windows (PowerShell 7)
python -m pip uninstall -y agent-killswitch
Remove-Item -Recurse -Force "$HOME\.agent-killswitch" -ErrorAction SilentlyContinue
```

Remove any `PreToolUse` hook or `~/.ssh/config` `Match exec` block you added manually to return to stock behavior.

---

## How This Was Built & Tested

Architected by a production systems/NetOps operator running multi-vendor AI coding fleets daily. Zero runtime dependencies, strict `ruff` linting, and automated CI across `ubuntu-latest`, `windows-latest`, and `macos-latest`:

```bash
ruff check agent_killswitch killswitch.py tests agensi-skill/scripts
python -m unittest discover -s tests -p "test_*.py" -v
```

## Full Production Suite, Bundles & Cloud Control Plane

`agent-killswitch` is the free open-source foundation of the **Integrity Harness** ecosystem:

- **Cloud Control Plane (Hybrid SaaS):** [integrity-harness.pages.dev](https://integrity-harness.pages.dev) — tamper-evident SHA-256 Cloud Witness notarization, central multi-host Killswitch API, and team license management.
- **1-Click MCP Skills & Paid Packs (Agensi Storefront):** [agensi.io/r/BLACKHOPE](https://www.agensi.io/r/BLACKHOPE)
  - **Production Agent Reliability Suite ($35, Save 19%):** [Evidence-Budget Test & Monitor Gate + Zero-LLM Swarm Heartbeat & Orthogonal Consensus](https://www.agensi.io/bundles/production-agent-reliability-suite)
  - **Master All-Access Agent Governance Bundle ($79, Save 48% off $151):** [All 4 Paid Governance Packs (Evidence Gate + Swarm Consensus + Uroboros Ops-Route Audit + Cross-Host pwsh 7 / Linux Safety Suite)](https://www.agensi.io/bundles/master-all-access-agent-governance-bundle)
- **Free Companion OSS Tool:** [BlackBadHope/agent-token-forensics](https://github.com/BlackBadHope/agent-token-forensics) — read-only JSONL token, prompt-cache, and retry-loop forensics across Claude Code, Codex CLI, Cursor, and Gemini.

## License

MIT — see [LICENSE](LICENSE).
