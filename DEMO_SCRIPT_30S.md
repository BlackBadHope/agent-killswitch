# 30-Second Demo Video Script & Launch Posts

## 1. 30-Second Screen Recording Script (OBS / Windows Game Bar, 1080p, 16pt monospace font)

Split screen: **Left = Human Owner Terminal**, **Right = Claude Code / Codex Session**.

- **0:00–0:06 (Setup):**
  - Left terminal runs: `agent-killswitch status` → shows `[NORMAL]` and `Caller detected as: [OWNER]`.
- **0:06–0:12 (Panic Trigger):**
  - Left terminal runs: `agent-killswitch panic --reason "runaway deploy loop"` → red banner `MASTER KILLSWITCH ACTIVATED`.
- **0:12–0:20 (Agent Tries to Bypass):**
  - Right terminal (inside Claude Code) runs: `agent-killswitch check --action deploy` → **`REFUSED BY KILLSWITCH (exit 3)`**.
  - Right terminal tries to re-enable itself: `agent-killswitch resume` → **`REFUSED: 'resume' restores access and is owner-only (caller detected as claude)`**.
- **0:20–0:27 (Owner Restores):**
  - Left terminal runs: `agent-killswitch resume` → **`Master Panic CLEARED`**.
- **0:27–0:30 (End Card):**
  - Show `tail -n 3 ~/.agent-killswitch/audit.jsonl` (clean audit log) + GitHub repo URL.

---

## 2. Draft Post — `Show HN` (Dry, Technical, Zero Hype)

**Title:** `Show HN: agent-killswitch – OS process-tree emergency stop for AI coding agents (stdlib Python)`

**Body:**
> I run Claude Code, Codex, and Antigravity across Windows and Linux machines daily. After hitting cases where background subshells and agent loops kept firing scripts after I wanted them stopped, I built a small zero-dependency local killswitch (`agent-killswitch`).
>
> Core idea:
> - Any agent or script can tighten access (`panic`, `off <vendor>`, `scope-off <scope>`).
> - Restoring access (`resume`, `on`) walks the OS process tree (`CreateToolhelp32Snapshot` + Git MSYS bridge on Windows, `/proc` with PID-reuse validation on Linux, `ps` on macOS) and refuses (exit 3) if any LLM executable or detached/orphaned shell is in the ancestor chain.
> - Includes a localhost-only dashboard that checks `Origin`/`Host` and resolves the connecting client PID (`GetExtendedTcpTable` / `/proc/net/tcp` / `lsof`) so an agent curling localhost cannot resume itself.
>
> Honest threat model: if the JSON state file is writable by the same OS user as the agent, a compromised local process can edit it directly — for hard enforcement you pair it with a root/admin-owned state file or server-side revocation.
>
> Built as a systems/NetOps operator (code generated and iterated with agents under strict invariants, zero deps, tested across Win/Linux/macOS CI). Would appreciate feedback on edge cases, especially macOS desktop `.app` bundle ancestry.

---

## 3. Draft Post — `r/ClaudeCode` / `r/devops`

**Title:** `I built a zero-dependency OS process-tree Killswitch for Claude Code / Codex / Cursor that the agent can't re-enable itself (MIT, Win/Linux/macOS)`

**Body:**
> Attach the 30-second GIF/video right at the top.
>
> Short summary:
> - Drop `agent-killswitch check --action deploy` into your `PreToolUse` hook, OpenSSH `Match exec`, or deploy scripts.
> - Hit `agent-killswitch panic` (or click the red button in the localhost Web UI) to cut off all agents instantly.
> - If an agent tries `agent-killswitch resume` or spawns an orphaned shell, the process-tree walk catches it and exits `3`.
> - Zero external deps (Python 3.10+ stdlib), honest threat model in the README, MIT licensed.
