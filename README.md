# agent-killswitch

[![CI](https://github.com/BlackBadHope/agent-killswitch/actions/workflows/ci.yml/badge.svg)](https://github.com/BlackBadHope/agent-killswitch/actions/workflows/ci.yml)

**An OS process-tree emergency killswitch for autonomous AI coding agents** (Claude Code, Codex CLI, Cursor, Antigravity, Aider, Copilot, Windsurf, Gemini CLI, Grok).

- **Zero runtime dependencies** — pure Python 3.10+ standard library.
- **Tighten-only for agents, owner-only restore:** any agent or script can hit `panic` or disable a vendor/scope, but `resume` and `on` walk the OS process tree and **refuse (exit `3`)** whenever an LLM ancestor or orphaned shell is detected.
- **Cross-platform:** Windows (`CreateToolhelp32Snapshot` + Git MSYS bridge + `GetExtendedTcpTable`), Linux (`/proc` with PID-reuse validation + `/proc/net/tcp`), and macOS (`ps` + `lsof`).
- **Fail-closed:** corrupt or unreadable state defaults to Master Panic active.

---

## Threat Model (Read Before Trusting This)

Security tools lose trust when they claim magic. Here is what `agent-killswitch` enforces — and where its boundary is:

1. **Process-ancestry caller detection:**
   - **Windows:** walks Win32 `CreateToolhelp32Snapshot`, bridges Git/MSYS `fork/exec` chains via `ps.exe`, and detects browser clients on `127.0.0.1` via `GetExtendedTcpTable`. Orphaned shells (`Start-Process pwsh` whose parent exited) fail closed as `unknown_llm`.
   - **Linux:** walks `/proc/<pid>/stat`, `exe`, `comm`, and `cmdline` up to PID `1`, checks start times against PID reuse, and re-validates the full chain on a second pass. SSH sessions and detached `tmux`/`screen` shells never qualify as `owner`.
   - **macOS:** walks `/bin/ps -axo pid=,ppid=,comm=` up to `launchd` (PID `1`) and resolves loopback dashboard peers via `/usr/sbin/lsof` (no `sudo` required). *Note: CLI & loopback peer checks are verified on GitHub Actions `macos-latest` (Apple Silicon); desktop `.app` bundle markers (`Claude.app`, `Cursor.app`) are marked experimental — PRs welcome.*
2. **Cooperative local file boundary:**
   - If `~/.agent-killswitch/state.json` is writable by the same OS user account that runs your coding agent, a malicious process under that same user *can* directly edit the file or bypass your wrapper scripts.
   - **How to make enforcement hard:**
     - **Single host:** place the state file under a root/Administrator-owned directory (read-only to the developer user), or run sensitive deploy/SSH scripts via a privileged wrapper that calls `agent-killswitch check`.
     - **Teams & multi-host fleets:** pair the local harness with an external **Cloud Control Plane** (tamper-evident SHA-256 Cloud Witness, central web killswitch, and server-side token revocation).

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
