#!/usr/bin/env python3
"""Generate Integrity Technical Monograph SVG assets for agent-killswitch.

Follows the unified Integrity Technical Monograph design system:
- GitHub-native surfaces (#0d1117 dark / #ffffff light)
- Signal Crimson signature accent (#f85149 dark / #cf222e light)
- Concentric border radii (16 -> 12 -> 6)
- Zero eyebrows, zero one-sided accent bars, zero macOS traffic-light dots
- Strict GitHub CSP safety (no external fonts, @import, scripts, or remote URLs)
"""

from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

OUT_DIR = Path(__file__).resolve().parent

FONT_SANS = '-apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif'
FONT_MONO = 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace'

THEMES = {
    "dark": {
        "bg_canvas": "#0d1117",
        "bg_surface": "#161b22",
        "bg_elevated": "#1c2128",
        "bg_inset": "#0d1117",
        "border": "#30363d",
        "border_strong": "#484f58",
        "text_primary": "#f0f6fc",
        "text_secondary": "#9198a1",
        "text_muted": "#6e7681",
        "grid_dot": "#21262d",
        "grid_opacity": "0.45",
        "accent": "#f85149",
        "accent_fill": "rgba(248,81,73,0.12)",
        "accent_border": "rgba(248,81,73,0.38)",
        "pass": "#3fb950",
        "pass_fill": "rgba(63,185,80,0.12)",
        "pass_border": "rgba(63,185,80,0.35)",
        "block": "#f85149",
        "block_fill": "rgba(248,81,73,0.12)",
        "block_border": "rgba(248,81,73,0.35)",
    },
    "light": {
        "bg_canvas": "#ffffff",
        "bg_surface": "#f6f8fa",
        "bg_elevated": "#ffffff",
        "bg_inset": "#f6f8fa",
        "border": "#d0d7de",
        "border_strong": "#afb8c1",
        "text_primary": "#1f2328",
        "text_secondary": "#59636e",
        "text_muted": "#6e7781",
        "grid_dot": "#e6ebf1",
        "grid_opacity": "0.65",
        "accent": "#cf222e",
        "accent_fill": "#ffebe9",
        "accent_border": "#ffaba8",
        "pass": "#1a7f37",
        "pass_fill": "#dafbe1",
        "pass_border": "#82e596",
        "block": "#cf222e",
        "block_fill": "#ffebe9",
        "block_border": "#ffaba8",
    },
}


def pill(
    x: float,
    y: float,
    w: float,
    h: float,
    text: str,
    fill: str,
    stroke: str,
    text_fill: str,
    font_size: float = 11.5,
    font_weight: int = 600,
) -> str:
    cx = x + w / 2
    cy = y + h / 2 + font_size * 0.35
    return (
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" '
        f'fill="{fill}" stroke="{stroke}" stroke-width="1"/>\n'
        f'<text x="{cx:.1f}" y="{cy:.1f}" text-anchor="middle" '
        f'font-family="{FONT_MONO}" font-size="{font_size}" '
        f'font-weight="{font_weight}" fill="{text_fill}">{escape(text)}</text>'
    )


def build_architecture(mode: str) -> str:
    t = THEMES[mode]
    uid = f"ak-arch-{mode}"
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1160 540" role="img" aria-labelledby="{uid}-title {uid}-desc">
  <title id="{uid}-title">agent-killswitch Architecture — Process-Ancestry Gate and 5-Stage Escalation Ladder</title>
  <desc id="{uid}-desc">Swiss hardware-safety schematic showing Caller Entrypoint, OS Process-Ancestry Inspector, Asymmetric Tighten/Restore Split, and the 5-Stage Escalation Ladder (Lock, Freeze, Net-Cut, Harden, Cloud Panic).</desc>
  <defs>
    <pattern id="{uid}-dots" width="24" height="24" patternUnits="userSpaceOnUse">
      <circle cx="2" cy="2" r="1" fill="{t['grid_dot']}" opacity="{t['grid_opacity']}"/>
    </pattern>
    <marker id="{uid}-arrow" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="{t['border_strong']}"/>
    </marker>
    <marker id="{uid}-arrow-accent" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="{t['accent']}"/>
    </marker>
  </defs>

  <!-- Outer Monograph Frame (rx=16) -->
  <rect x="0.5" y="0.5" width="1159" height="539" rx="16" fill="{t['bg_canvas']}" stroke="{t['border']}" stroke-width="1"/>
  <rect x="1" y="1" width="1158" height="538" rx="15" fill="url(#{uid}-dots)"/>

  <!-- Header (No eyebrow) -->
  <g transform="translate(28, 26)">
    <!-- Minimal 1.5px hardware toggle icon -->
    <rect x="0" y="2" width="36" height="36" rx="8" fill="{t['accent_fill']}" stroke="{t['accent_border']}" stroke-width="1"/>
    <path d="M 18 11 L 18 19 M 13.5 14.5 A 6.5 6.5 0 1 0 22.5 14.5" fill="none" stroke="{t['accent']}" stroke-width="1.75" stroke-linecap="round"/>

    <text x="50" y="20" font-family='{FONT_SANS}' font-size="21" font-weight="700" letter-spacing="-0.02em" fill="{t['text_primary']}">agent-killswitch — Process-Ancestry Gate &amp; Escalation Ladder</text>
    <text x="50" y="40" font-family='{FONT_SANS}' font-size="13.5" font-weight="400" fill="{t['text_secondary']}">Any caller can tighten or trip PANIC; restoring access walks the live OS process tree and refuses LLM ancestors.</text>
  </g>
  {pill(936, 30, 196, 26, "integrity-killswitch v0.3.1", t['bg_surface'], t['border'], t['text_secondary'], 11.5, 600)}

  <!-- TOP PLANE: 3 Spacious Cards (y=88..280, h=192, rx=12) -->

  <!-- Card 1: Caller Entrypoint -->
  <rect x="28" y="88" width="332" height="192" rx="12" fill="{t['bg_surface']}" stroke="{t['border']}" stroke-width="1"/>
  <text x="48" y="116" font-family='{FONT_SANS}' font-size="15" font-weight="600" fill="{t['text_primary']}">1. Caller Entrypoint</text>
  {pill(260, 99, 82, 22, "11 vendors", t['bg_elevated'], t['border'], t['text_secondary'], 11.5, 600)}
  <line x1="48" y1="130" x2="340" y2="130" stroke="{t['border']}" stroke-width="1"/>
  <g font-family='{FONT_SANS}' font-size="12.5" fill="{t['text_secondary']}">
    <text x="48" y="155"><tspan font-weight="600" fill="{t['text_primary']}">5-IDE Hooks:</tspan> Claude, Codex, Cursor,</text>
    <text x="48" y="175">Gemini CLI, Antigravity (<tspan font-family='{FONT_MONO}' font-size="12" fill="{t['text_primary']}">exit 2</tspan> JSON)</text>
    <text x="48" y="200"><tspan font-weight="600" fill="{t['text_primary']}">CLI &amp; MCP:</tspan> <tspan font-family='{FONT_MONO}' font-size="12">check · panic · resume</tspan></text>
    <text x="48" y="223"><tspan font-weight="600" fill="{t['text_primary']}">Web UI:</tspan> <tspan font-family='{FONT_MONO}' font-size="12">127.0.0.1</tspan> Same-Origin + PID</text>
  </g>
  {pill(48, 240, 292, 26, "5 scopes: secrets · ssh · deploy · git · db", t['bg_inset'], t['border'], t['text_muted'], 11.5, 500)}

  <!-- Arrow 1 -> 2 -->
  <line x1="360" y1="184" x2="394" y2="184" stroke="{t['border_strong']}" stroke-width="1.5" marker-end="url(#{uid}-arrow)"/>

  <!-- Card 2: OS Process-Ancestry Inspector -->
  <rect x="400" y="88" width="356" height="192" rx="12" fill="{t['bg_surface']}" stroke="{t['border']}" stroke-width="1"/>
  <text x="420" y="116" font-family='{FONT_SANS}' font-size="15" font-weight="600" fill="{t['text_primary']}">2. OS Ancestry Inspector</text>
  {pill(658, 99, 80, 22, "fail-closed", t['accent_fill'], t['accent_border'], t['accent'], 11.5, 600)}
  <line x1="420" y1="130" x2="736" y2="130" stroke="{t['border']}" stroke-width="1"/>
  <g font-family='{FONT_SANS}' font-size="12.5" fill="{t['text_secondary']}">
    <text x="420" y="155"><tspan font-weight="600" fill="{t['text_primary']}">Windows:</tspan> <tspan font-family='{FONT_MONO}' font-size="12">CreateToolhelp32Snapshot</tspan> + TcpTable</text>
    <text x="420" y="179"><tspan font-weight="600" fill="{t['text_primary']}">Linux:</tspan> <tspan font-family='{FONT_MONO}' font-size="12">/proc/&lt;pid&gt;</tspan> dual-pass + PID reuse</text>
    <text x="420" y="203"><tspan font-weight="600" fill="{t['text_primary']}">macOS:</tspan> <tspan font-family='{FONT_MONO}' font-size="12">/bin/ps</tspan> to PID 1 + <tspan font-family='{FONT_MONO}' font-size="12">lsof</tspan> peer</text>
    <text x="420" y="226"><tspan font-weight="600" fill="{t['text_primary']}">Orphans:</tspan> detached shells -&gt; <tspan font-family='{FONT_MONO}' font-size="12" fill="{t['accent']}">unknown_llm</tspan></text>
  </g>
  {pill(420, 240, 316, 26, "--vendor never overrides OS-detected LLM", t['accent_fill'], t['accent_border'], t['accent'], 11.5, 600)}

  <!-- Arrow 2 -> 3 -->
  <line x1="756" y1="184" x2="790" y2="184" stroke="{t['accent']}" stroke-width="1.5" marker-end="url(#{uid}-arrow-accent)"/>

  <!-- Card 3: Asymmetric Authority Split -->
  <rect x="796" y="88" width="336" height="192" rx="12" fill="{t['bg_surface']}" stroke="{t['border']}" stroke-width="1"/>
  <text x="816" y="116" font-family='{FONT_SANS}' font-size="15" font-weight="600" fill="{t['text_primary']}">3. Tighten / Restore Split</text>
  <line x1="816" y1="130" x2="1112" y2="130" stroke="{t['border']}" stroke-width="1"/>

  <!-- Inner box A: Tighten Any -->
  <rect x="816" y="142" width="296" height="54" rx="6" fill="{t['accent_fill']}" stroke="{t['accent_border']}" stroke-width="1"/>
  <text x="828" y="162" font-family='{FONT_SANS}' font-size="13" font-weight="600" fill="{t['accent']}">Tighten — Any Caller Allowed</text>
  <text x="828" y="182" font-family='{FONT_MONO}' font-size="12" fill="{t['text_primary']}">panic · off · scope-off · freeze · net-cut</text>

  <!-- Inner box B: Restore Owner-Only -->
  <rect x="816" y="206" width="296" height="60" rx="6" fill="{t['pass_fill']}" stroke="{t['pass_border']}" stroke-width="1"/>
  <text x="828" y="227" font-family='{FONT_SANS}' font-size="13" font-weight="600" fill="{t['pass']}">Restore — Owner Only</text>
  {pill(1036, 211, 66, 20, "LLM: 3", t['block_fill'], t['block_border'], t['block'], 11, 700)}
  <text x="828" y="251" font-family='{FONT_MONO}' font-size="12" fill="{t['text_primary']}">resume · on · thaw · net-restore</text>

  <!-- Vertical connector Top -> Bottom Plane -->
  <line x1="578" y1="280" x2="578" y2="306" stroke="{t['accent']}" stroke-width="1.5" marker-end="url(#{uid}-arrow-accent)"/>

  <!-- BOTTOM PLANE: 5-Stage Escalation Ladder (y=312..514, h=202, rx=12) -->
  <rect x="28" y="312" width="1104" height="202" rx="12" fill="{t['bg_surface']}" stroke="{t['border']}" stroke-width="1"/>
  <text x="48" y="340" font-family='{FONT_SANS}' font-size="15" font-weight="600" fill="{t['text_primary']}">5-Stage Mechanical Escalation Ladder</text>
  <text x="358" y="340" font-family='{FONT_SANS}' font-size="13" fill="{t['text_secondary']}">Composable defense from user-space hooks to kernel firewall and fleet sync</text>
  {pill(934, 322, 178, 24, "0 runtime deps · stdlib", t['bg_inset'], t['border'], t['text_muted'], 11.5, 600)}

  <!-- Row 1 of Escalation Ladder: Stages 1, 2, 3 (3 cards, w=346, h=68, rx=6) -->
  <!-- Stage 1: LOCK -->
  <rect x="48" y="356" width="346" height="68" rx="6" fill="{t['bg_elevated']}" stroke="{t['border']}" stroke-width="1"/>
  {pill(60, 368, 34, 22, "01", t['accent_fill'], t['accent_border'], t['accent'], 11.5, 700)}
  <text x="104" y="384" font-family='{FONT_SANS}' font-size="13.5" font-weight="600" fill="{t['text_primary']}">LOCK — Master Panic State</text>
  <text x="60" y="408" font-family='{FONT_SANS}' font-size="12.5" fill="{t['text_secondary']}">Latches <tspan font-family='{FONT_MONO}' font-size="12">state.json</tspan> · CLI <tspan font-family='{FONT_MONO}' font-size="12" fill="{t['accent']}">exit 3</tspan> / hook <tspan font-family='{FONT_MONO}' font-size="12">exit 2</tspan></text>

  <!-- Stage 2: FREEZE -->
  <rect x="407" y="356" width="346" height="68" rx="6" fill="{t['bg_elevated']}" stroke="{t['border']}" stroke-width="1"/>
  {pill(419, 368, 34, 22, "02", t['accent_fill'], t['accent_border'], t['accent'], 11.5, 700)}
  <text x="463" y="384" font-family='{FONT_SANS}' font-size="13.5" font-weight="600" fill="{t['text_primary']}">FREEZE — Process Tree Stop</text>
  <text x="419" y="408" font-family='{FONT_SANS}' font-size="12.5" fill="{t['text_secondary']}">POSIX <tspan font-family='{FONT_MONO}' font-size="12">SIGSTOP</tspan> on agent trees (Win: safe plan)</text>

  <!-- Stage 3: NET-CUT -->
  <rect x="766" y="356" width="346" height="68" rx="6" fill="{t['bg_elevated']}" stroke="{t['border']}" stroke-width="1"/>
  {pill(778, 368, 34, 22, "03", t['accent_fill'], t['accent_border'], t['accent'], 11.5, 700)}
  <text x="822" y="384" font-family='{FONT_SANS}' font-size="13.5" font-weight="600" fill="{t['text_primary']}">NET-CUT — Kernel Firewall</text>
  <text x="778" y="408" font-family='{FONT_SANS}' font-size="12.5" fill="{t['text_secondary']}">Blocks TCP/UDP 80·443 · keeps SSH, DNS, loopback</text>

  <!-- Row 2 of Escalation Ladder: Stages 4, 5 (2 cards, w=526, h=64, rx=6) -->
  <!-- Stage 4: HARDEN -->
  <rect x="48" y="436" width="526" height="64" rx="6" fill="{t['bg_elevated']}" stroke="{t['border']}" stroke-width="1"/>
  {pill(60, 448, 34, 22, "04", t['accent_fill'], t['accent_border'], t['accent'], 11.5, 700)}
  <text x="104" y="464" font-family='{FONT_SANS}' font-size="13.5" font-weight="600" fill="{t['text_primary']}">HARDEN — System-Owned State ACLs</text>
  <text x="60" y="486" font-family='{FONT_SANS}' font-size="12.5" fill="{t['text_secondary']}"><tspan font-family='{FONT_MONO}' font-size="12">/etc/agent-killswitch</tspan> (0755/0644) · <tspan font-family='{FONT_MONO}' font-size="12">C:\\ProgramData</tspan> universal SIDs</text>

  <!-- Stage 5: CLOUD PANIC -->
  <rect x="586" y="436" width="526" height="64" rx="6" fill="{t['bg_elevated']}" stroke="{t['border']}" stroke-width="1"/>
  {pill(598, 448, 34, 22, "05", t['accent_fill'], t['accent_border'], t['accent'], 11.5, 700)}
  <text x="642" y="464" font-family='{FONT_SANS}' font-size="13.5" font-weight="600" fill="{t['text_primary']}">CLOUD PANIC — Remote Fleet Sync</text>
  <text x="598" y="486" font-family='{FONT_SANS}' font-size="12.5" fill="{t['text_secondary']}"><tspan font-family='{FONT_MONO}' font-size="12">cloud-sync</tspan> polls 15s TTL · latches remote Master PANIC locally</text>
</svg>
'''


def build_demo(mode: str) -> str:
    t = THEMES[mode]
    uid = f"ak-demo-{mode}"
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1160 400" role="img" aria-labelledby="{uid}-title {uid}-desc">
  <title id="{uid}-title">agent-killswitch Live Terminal Verification — Status, Panic, Check, and Owner-Only Resume Refusal</title>
  <desc id="{uid}-desc">Swiss terminal specimen showing agent-killswitch status with OS process-tree attribution, Master Panic activation, deploy check refusal with exit 3, and LLM self-restore refusal with exit 3.</desc>
  <defs>
    <pattern id="{uid}-dots" width="24" height="24" patternUnits="userSpaceOnUse">
      <circle cx="2" cy="2" r="1" fill="{t['grid_dot']}" opacity="{t['grid_opacity']}"/>
    </pattern>
  </defs>

  <!-- Outer Monograph Frame (rx=16) -->
  <rect x="0.5" y="0.5" width="1159" height="399" rx="16" fill="{t['bg_canvas']}" stroke="{t['border']}" stroke-width="1"/>
  <rect x="1" y="1" width="1158" height="398" rx="15" fill="url(#{uid}-dots)"/>

  <!-- Swiss Terminal Frame (rx=12, NO macOS traffic lights) -->
  <rect x="20" y="20" width="1120" height="360" rx="12" fill="{t['bg_surface']}" stroke="{t['border']}" stroke-width="1"/>
  <!-- Swiss Header Rail (height=36, 1px divider) -->
  <path d="M 20 32 Q 20 20 32 20 L 1128 20 Q 1140 20 1140 32 L 1140 56 L 20 56 Z" fill="{t['bg_elevated']}"/>
  <line x1="20" y1="56" x2="1140" y2="56" stroke="{t['border']}" stroke-width="1"/>

  <!-- Minimal 1.5px terminal prompt icon -->
  <path d="M 38 33 L 44 38 L 38 43 M 47 43 L 54 43" fill="none" stroke="{t['accent']}" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
  <text x="64" y="42" font-family='{FONT_MONO}' font-size="12" font-weight="600" fill="{t['text_primary']}">pwsh 7 — agent-killswitch live verification</text>
  <text x="380" y="42" font-family='{FONT_MONO}' font-size="12" fill="{t['text_muted']}">Win32 · Python 3.12 · zero-write status</text>
  {pill(974, 27, 150, 22, "v0.3.1 · 66 tests", t['bg_inset'], t['border'], t['text_secondary'], 11.5, 600)}

  <!-- Terminal Body (12.5px mono, >=22px line height) -->
  <g font-family='{FONT_MONO}' font-size="12.5">
    <!-- Step 1: Zero-arg status -->
    <text x="40" y="84" fill="{t['text_muted']}">$ <tspan fill="{t['text_primary']}" font-weight="700">agent-killswitch</tspan> <tspan fill="{t['text_muted']}"># zero-arg status + OS process-tree inspection</tspan></text>
    <text x="40" y="106" fill="{t['text_secondary']}">  Status:  <tspan fill="{t['pass']}" font-weight="700">[NORMAL: PER-VENDOR POLICY]</tspan>  <tspan fill="{t['text_muted']}">~/.agent-killswitch/state.json</tspan></text>
    <text x="40" y="128" fill="{t['text_secondary']}">  Caller:  <tspan fill="{t['accent']}" font-weight="700">[ANTIGRAVITY]</tspan>  <tspan fill="{t['text_muted']}">python.exe &lt;- pwsh.exe &lt;- language_server.exe &lt;- antigravity.exe</tspan></text>
    <text x="40" y="150" fill="{t['text_secondary']}">  Vendors (11): <tspan fill="{t['text_primary']}">claude · codex · cursor · antigravity · copilot · aider · cline · windsurf · +3</tspan></text>
    <text x="40" y="172" fill="{t['text_secondary']}">  Scopes  (5):  <tspan fill="{t['pass']}">secrets · ssh · deploy · git_push · db_write</tspan> <tspan fill="{t['text_muted']}">[ALL ACTIVE]</tspan></text>
    {pill(1018, 90, 102, 24, "POLICY OK", t['pass_fill'], t['pass_border'], t['pass'], 11.5, 700)}

    <line x1="40" y1="190" x2="1120" y2="190" stroke="{t['border']}" stroke-width="1" stroke-dasharray="4 4"/>

    <!-- Step 2: Master Panic -->
    <text x="40" y="216" fill="{t['text_muted']}">$ <tspan fill="{t['text_primary']}" font-weight="700">agent-killswitch panic --reason "unexpected prod diff"</tspan></text>
    <text x="40" y="238" fill="{t['accent']}" font-weight="700">  MASTER KILLSWITCH ACTIVATED: ALL AI AGENT ACCESS IS CUT OFF</text>
    {pill(1018, 218, 102, 24, "PANIC ON", t['block_fill'], t['block_border'], t['block'], 11.5, 700)}

    <!-- Step 3: Action Gate Refusal -->
    <text x="40" y="274" fill="{t['text_muted']}">$ <tspan fill="{t['text_primary']}" font-weight="700">agent-killswitch check --action deploy --target prod-api</tspan></text>
    <text x="40" y="296" fill="{t['accent']}">  REFUSED BY KILLSWITCH: MASTER PANIC ACTIVE (unexpected prod diff)</text>
    {pill(1018, 276, 102, 24, "exit 3", t['block_fill'], t['block_border'], t['block'], 11.5, 700)}

    <!-- Step 4: Owner-Only Resume Refused -->
    <text x="40" y="332" fill="{t['text_muted']}">$ <tspan fill="{t['text_primary']}" font-weight="700">agent-killswitch resume</tspan> <tspan fill="{t['text_muted']}"># agent self-restore -&gt; blocked by OS ancestry</tspan></text>
    <text x="40" y="354" fill="{t['accent']}">  REFUSED: 'resume' restores access and is owner-only (caller: antigravity).</text>
    {pill(1018, 334, 102, 24, "exit 3", t['block_fill'], t['block_border'], t['block'], 11.5, 700)}
  </g>
</svg>
'''


def build_banner(mode: str) -> str:
    t = THEMES[mode]
    uid = f"ak-banner-{mode}"
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1160 180" role="img" aria-labelledby="{uid}-title {uid}-desc">
  <title id="{uid}-title">agent-killswitch — OS Process-Tree Emergency Killswitch</title>
  <desc id="{uid}-desc">Integrity Technical Monograph masthead for agent-killswitch v0.3.1.</desc>
  <defs>
    <pattern id="{uid}-dots" width="24" height="24" patternUnits="userSpaceOnUse">
      <circle cx="2" cy="2" r="1" fill="{t['grid_dot']}" opacity="{t['grid_opacity']}"/>
    </pattern>
  </defs>

  <rect x="0.5" y="0.5" width="1159" height="179" rx="16" fill="{t['bg_canvas']}" stroke="{t['border']}" stroke-width="1"/>
  <rect x="1" y="1" width="1158" height="178" rx="15" fill="url(#{uid}-dots)"/>

  <!-- Brand Mark -->
  <rect x="32" y="42" width="52" height="52" rx="12" fill="{t['accent_fill']}" stroke="{t['accent_border']}" stroke-width="1"/>
  <path d="M 58 55 L 58 67 M 51.5 60.5 A 9.5 9.5 0 1 0 64.5 60.5" fill="none" stroke="{t['accent']}" stroke-width="2" stroke-linecap="round"/>

  <!-- Title + Subtitle + Install -->
  <text x="102" y="68" font-family='{FONT_SANS}' font-size="26" font-weight="700" letter-spacing="-0.02em" fill="{t['text_primary']}">agent-killswitch</text>
  {pill(310, 47, 68, 24, "v0.3.1", t['accent_fill'], t['accent_border'], t['accent'], 11.5, 700)}
  <text x="102" y="96" font-family='{FONT_SANS}' font-size="14" fill="{t['text_secondary']}">OS process-tree emergency killswitch, 5-IDE hooks &amp; kernel firewall cutoff.</text>
  {pill(102, 114, 286, 28, "$ pipx install integrity-killswitch", t['bg_surface'], t['border'], t['text_primary'], 12, 600)}

  <!-- Right Spec Card (rx=12) -->
  <rect x="720" y="30" width="408" height="120" rx="12" fill="{t['bg_surface']}" stroke="{t['border']}" stroke-width="1"/>
  <text x="742" y="58" font-family='{FONT_MONO}' font-size="12" font-weight="600" fill="{t['accent']}">TIGHTEN</text>
  <text x="822" y="58" font-family='{FONT_SANS}' font-size="13" fill="{t['text_primary']}">Any caller (panic · freeze · net-cut)</text>
  <line x1="742" y1="74" x2="1106" y2="74" stroke="{t['border']}" stroke-width="1"/>
  <text x="742" y="98" font-family='{FONT_MONO}' font-size="12" font-weight="600" fill="{t['pass']}">RESTORE</text>
  <text x="822" y="98" font-family='{FONT_SANS}' font-size="13" fill="{t['text_primary']}">Human owner only (LLM -&gt; exit 3)</text>
  <text x="742" y="130" font-family='{FONT_MONO}' font-size="11.5" fill="{t['text_muted']}">11 vendors · 5-IDE hooks · 66 tests · 0 deps</text>
</svg>
'''


def build_badge(label: str, value: str, value_color: str, value_bg: str) -> str:
    label_w = max(56, int(len(label) * 6.8) + 20)
    value_w = max(46, int(len(value) * 6.8) + 20)
    total_w = label_w + value_w
    lx = label_w / 2
    vx = label_w + value_w / 2
    cid = "r-" + "".join(ch for ch in label.lower() if ch.isalnum())
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="24" viewBox="0 0 {total_w} 24" role="img" aria-label="{escape(label)}: {escape(value)}">
  <title>{escape(label)}: {escape(value)}</title>
  <clipPath id="{cid}"><rect width="{total_w}" height="24" rx="6" fill="#fff"/></clipPath>
  <g clip-path="url(#{cid})">
    <rect width="{label_w}" height="24" fill="#161b22"/>
    <rect x="{label_w}" width="{value_w}" height="24" fill="{value_bg}"/>
    <line x1="{label_w}" y1="0" x2="{label_w}" y2="24" stroke="#30363d" stroke-width="1"/>
  </g>
  <rect x="0.5" y="0.5" width="{total_w - 1}" height="23" rx="5.5" fill="none" stroke="#30363d" stroke-width="1"/>
  <g font-family='{FONT_SANS}' font-size="11.5" font-weight="600" text-anchor="middle">
    <text x="{lx:.1f}" y="16" fill="#9198a1">{escape(label)}</text>
    <text x="{vx:.1f}" y="16" fill="{value_color}">{escape(value)}</text>
  </g>
</svg>
'''


def main() -> None:
    for mode in ("dark", "light"):
        (OUT_DIR / f"architecture-{mode}.svg").write_text(build_architecture(mode), encoding="utf-8")
        (OUT_DIR / f"demo-{mode}.svg").write_text(build_demo(mode), encoding="utf-8")
        (OUT_DIR / f"banner-{mode}.svg").write_text(build_banner(mode), encoding="utf-8")

    badges = {
        "badge-license.svg": ("license", "MIT", "#f0f6fc", "#0d1117"),
        "badge-python.svg": ("python", "3.10+", "#f0f6fc", "#0d1117"),
        "badge-deps.svg": ("runtime deps", "0 (stdlib)", "#f85149", "#1c1215"),
        "badge-tests.svg": ("tests", "66 passed", "#3fb950", "#0f1e16"),
        "badge-platforms.svg": ("platforms", "Win · Linux · macOS", "#f0f6fc", "#0d1117"),
    }
    for filename, (label, val, col, bg) in badges.items():
        (OUT_DIR / filename).write_text(build_badge(label, val, col, bg), encoding="utf-8")

    print(f"Generated Monograph SVGs in {OUT_DIR}")


if __name__ == "__main__":
    main()
