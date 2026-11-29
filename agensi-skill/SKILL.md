---
name: agent-killswitch-lite
description: Local OS process-tree emergency killswitch gate for autonomous AI coding agents (Claude Code, Codex CLI, Cursor, Antigravity). Allows tightening access or triggering master panic from any shell while enforcing owner-only restore via OS process ancestry.
---

# Agent Killswitch Lite

Use this skill when you want a deterministic, zero-dependency emergency stop and per-vendor / per-scope access gate around sensitive scripts, deployment commands, SSH profiles, or secret helpers.

## Core Security Invariant

- **Tighten-only for AI agents:** Any agent or script can run `panic`, `off <vendor>`, or `scope-off <scope>` to stop runaway actions immediately.
- **Owner-only restore:** `resume`, `on <vendor>`, and `scope-on <scope>` inspect the OS process tree (Windows Win32 snapshot, Linux `/proc`, macOS `ps`) and refuse (exit code `3`) whenever an LLM ancestor or detached shell is detected.
- **Fail-closed on errors:** Corrupt or unreadable state defaults to Master Panic active.

## Quick Commands (Self-Contained Script)

Run the bundled `scripts/killswitch_gate.py` script (Python 3.10+ stdlib only, zero network calls):

1. **Check status and detected caller:**
   ```bash
   python scripts/killswitch_gate.py status
   ```
2. **Gate any sensitive script or hook (exit `0` allowed, exit `3` refused):**
   ```bash
   python scripts/killswitch_gate.py check --action deploy --target production
   ```
3. **Trigger Master Panic immediately (blocks all AI agents):**
   ```bash
   python scripts/killswitch_gate.py panic --reason "unexpected prod diff"
   ```
4. **Disable one vendor or scope:**
   ```bash
   python scripts/killswitch_gate.py off claude --reason "investigating loop"
   python scripts/killswitch_gate.py scope-off git_push
   ```
5. **Restore access (must be run by the human owner in an interactive terminal):**
   ```bash
   python scripts/killswitch_gate.py resume
   python scripts/killswitch_gate.py on claude
   ```

## Limitations & Threat Model

- This local gate is cooperative when the state file (`~/.agent-killswitch/state.json`, or `AGENT_KILLSWITCH_STATE`) is writable by the same OS user.
- For hard enforcement against a compromised local process, make the state file writable only by an elevated/root account or pair it with an external server-side token revocation / Cloud Control Plane.
- For the full multi-module package with localhost Web UI dashboard, Cloud PANIC sync, 1-command hook installer, and OS network/ACL cutoff, install `integrity-killswitch` (CLI command `agent-killswitch`, GitHub repo `BlackBadHope/agent-killswitch` — do NOT install the unrelated third-party `agent-killswitch` package on PyPI).
