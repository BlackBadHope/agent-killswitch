#!/usr/bin/env python3
# ruff: noqa: E501
"""Deterministic stdlib-only SVG asset generator for BlackBadHope/agent-killswitch.

Generates Light and Dark GitHub showcase banners, architecture diagram,
verified CLI terminal demo, and self-hosted badges in docs/assets/.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from html import escape as xml_escape
from pathlib import Path

ASSETS_DIR = Path(__file__).resolve().parent

SANS = "ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
MONO = "ui-monospace, 'Cascadia Code', 'JetBrains Mono', 'Fira Code', SFMono-Regular, Menlo, Consolas, monospace"


def _esc(text: str) -> str:
    return xml_escape(text, quote=True)


def _pill_width(text: str, font_size: float, mono: bool = False, pad_x: float = 20.0) -> int:
    factor = 0.63 if mono else 0.57
    return round(len(text) * font_size * factor + pad_x * 2)


def _theme_tokens(mode: str) -> dict[str, str]:
    if mode == "dark":
        return {
            "bg_start": "#090D13",
            "bg_mid": "#0D1726",
            "bg_end": "#220B0F",
            "dot_fill": "#1E293B",
            "dot_opacity": "0.65",
            "frame_stroke": "#263042",
            "card_bg": "#10141C",
            "card_alt": "#131822",
            "card_stroke": "#222A38",
            "card_stroke_hi": "#323E52",
            "text_primary": "#E6EDF5",
            "text_strong": "#F8FAFC",
            "text_secondary": "#8B97A8",
            "text_dim": "#64748B",
            "pill_bg": "#141B26",
            "pill_stroke": "#283447",
            "accent_bg": "#2B1115",
            "accent_stroke": "#7F1D1D",
            "accent_text": "#FCA5A5",
            "amber_bg": "#261B0A",
            "amber_stroke": "#854D0E",
            "amber_text": "#FDE047",
            "cobalt_bg": "#0F1E36",
            "cobalt_stroke": "#1E40AF",
            "cobalt_text": "#93C5FD",
            "mint_bg": "#0B241E",
            "mint_stroke": "#115E59",
            "mint_text": "#5EEAD4",
            "orbit_stroke": "#334155",
            "shield_fill": "#141017",
            "arrow_color": "#64748B",
            "term_bg": "#0B0E14",
            "term_bar": "#131822",
            "term_stroke": "#263042",
        }
    return {
        "bg_start": "#FFFFFF",
        "bg_mid": "#F6F9FC",
        "bg_end": "#FEF2F2",
        "dot_fill": "#CBD5E1",
        "dot_opacity": "0.55",
        "frame_stroke": "#D0D7DE",
        "card_bg": "#FFFFFF",
        "card_alt": "#F8FAFC",
        "card_stroke": "#D0D7DE",
        "card_stroke_hi": "#CBD5E1",
        "text_primary": "#0F172A",
        "text_strong": "#020617",
        "text_secondary": "#475569",
        "text_dim": "#64748B",
        "pill_bg": "#F1F5F9",
        "pill_stroke": "#CBD5E1",
        "accent_bg": "#FEF2F2",
        "accent_stroke": "#FECACA",
        "accent_text": "#B91C1C",
        "amber_bg": "#FFFBEB",
        "amber_stroke": "#FDE68A",
        "amber_text": "#B45309",
        "cobalt_bg": "#EFF6FF",
        "cobalt_stroke": "#BFDBFE",
        "cobalt_text": "#1D4ED8",
        "mint_bg": "#F0FDFA",
        "mint_stroke": "#99F6E4",
        "mint_text": "#0F766E",
        "orbit_stroke": "#CBD5E1",
        "shield_fill": "#FFF5F5",
        "arrow_color": "#64748B",
        "term_bg": "#0F172A",
        "term_bar": "#1E293B",
        "term_stroke": "#334155",
    }


def build_banner(mode: str) -> str:
    t = _theme_tokens(mode)
    glow_opacity = "0.24" if mode == "dark" else "0.14"

    # Bottom stat pills (100% live-verified)
    stats = [
        ("Python 3.10+ stdlib · 0 deps", "#F0B429"),
        ("66 tests · 35 subtests passing", "#2DD4A8"),
        ("Win32 · Linux · macOS", "#EF4444"),
        ("MIT License", "#58A6FF"),
    ]
    stat_svg_parts: list[str] = []
    cur_x = 290
    for label, dot_color in stats:
        w = _pill_width(label, 12.5, mono=True, pad_x=16) + 14
        stat_svg_parts.append(
            f'  <g transform="translate({cur_x}, 266)">\n'
            f'    <rect width="{w}" height="32" rx="8" fill="{t["pill_bg"]}" stroke="{t["pill_stroke"]}" stroke-width="1"/>\n'
            f'    <circle cx="14" cy="16" r="4" fill="{dot_color}"/>\n'
            f'    <text x="26" y="20.5" font-family="{MONO}" font-size="12.5" font-weight="600" fill="{t["text_primary"]}">{_esc(label)}</text>\n'
            f'  </g>'
        )
        cur_x += w + 12

    stats_block = "\n".join(stat_svg_parts)

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 340" width="1280" height="340" role="img" aria-labelledby="title desc">
  <title id="title">agent-killswitch — Integrity Harness Emergency Killswitch</title>
  <desc id="desc">Hero banner for BlackBadHope/agent-killswitch (PyPI: integrity-killswitch): OS process-tree emergency killswitch, 5-IDE fail-closed hooks, and kernel firewall cutoff for autonomous AI coding agents.</desc>
  <defs>
    <linearGradient id="hero" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="{t["bg_start"]}"/>
      <stop offset="55%" stop-color="{t["bg_mid"]}"/>
      <stop offset="100%" stop-color="{t["bg_end"]}"/>
    </linearGradient>
    <radialGradient id="crest-glow" cx="50%" cy="50%" r="50%">
      <stop offset="0%" stop-color="#EF4444" stop-opacity="{glow_opacity}"/>
      <stop offset="65%" stop-color="#EF4444" stop-opacity="0.06"/>
      <stop offset="100%" stop-color="#EF4444" stop-opacity="0"/>
    </radialGradient>
    <pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse">
      <circle cx="2" cy="2" r="1.05" fill="{t["dot_fill"]}" opacity="{t["dot_opacity"]}"/>
    </pattern>
  </defs>

  <rect x="1" y="1" width="1278" height="338" rx="18" fill="url(#hero)" stroke="{t["frame_stroke"]}" stroke-width="1.2"/>
  <rect x="2" y="2" width="1276" height="336" rx="17" fill="url(#dots)"/>

  <!-- Top accent hairline -->
  <rect x="290" y="1" width="220" height="3" rx="1.5" fill="#EF4444"/>
  <rect x="518" y="1" width="76" height="3" rx="1.5" fill="#F0B429"/>

  <!-- Left: BlackBadHope Integrity 4-Arc Crest + Circuit-Breaker Shield -->
  <g transform="translate(146, 170)">
    <circle cx="0" cy="0" r="112" fill="url(#crest-glow)"/>
    <circle cx="0" cy="0" r="80" fill="none" stroke="{t["orbit_stroke"]}" stroke-width="1.2" stroke-dasharray="3 5"/>

    <!-- 4 Canonical Integrity Harness Quarter-Arcs (r=68) -->
    <!-- Top-Right: Cobalt #58A6FF -->
    <path d="M 14 -66.5 A 68 68 0 0 1 66.5 -14" fill="none" stroke="#58A6FF" stroke-width="12" stroke-linecap="round"/>
    <!-- Bottom-Right: Amber-Gold #F0B429 -->
    <path d="M 66.5 14 A 68 68 0 0 1 14 66.5" fill="none" stroke="#F0B429" stroke-width="12" stroke-linecap="round"/>
    <!-- Bottom-Left: Violet #A78BFA -->
    <path d="M -14 66.5 A 68 68 0 0 1 -66.5 14" fill="none" stroke="#A78BFA" stroke-width="12" stroke-linecap="round"/>
    <!-- Top-Left: Phosphor-Mint #2DD4A8 -->
    <path d="M -66.5 -14 A 68 68 0 0 1 -14 -66.5" fill="none" stroke="#2DD4A8" stroke-width="12" stroke-linecap="round"/>

    <!-- Inner Crimson Ring -->
    <circle cx="0" cy="0" r="47" fill="{t["shield_fill"]}" stroke="#EF4444" stroke-width="2.2"/>

    <!-- Centerpiece: Hardware Circuit-Breaker & Process-Tree Shield -->
    <path d="M 0 -31 L 26 -20 L 26 2 C 26 19 14 29 0 35 C -14 29 -26 19 -26 2 L -26 -20 Z"
          fill="none" stroke="#EF4444" stroke-width="2.6" stroke-linejoin="round"/>
    <!-- Open breaker contacts + lightning cut -->
    <line x1="-15" y1="0" x2="-6" y2="0" stroke="#F0B429" stroke-width="3" stroke-linecap="round"/>
    <line x1="6" y1="0" x2="15" y2="0" stroke="#F0B429" stroke-width="3" stroke-linecap="round"/>
    <circle cx="-6" cy="0" r="2.6" fill="#F0B429"/>
    <circle cx="6" cy="0" r="2.6" fill="#F0B429"/>
    <!-- Tripped breaker lever angled up-left -->
    <line x1="-6" y1="0" x2="5" y2="-14" stroke="#EF4444" stroke-width="3.2" stroke-linecap="round"/>
    <!-- Process-tree nodes at shield base -->
    <line x1="0" y1="8" x2="0" y2="17" stroke="{t["text_secondary"]}" stroke-width="1.8"/>
    <line x1="-10" y1="17" x2="10" y2="17" stroke="{t["text_secondary"]}" stroke-width="1.8"/>
    <circle cx="0" cy="10" r="2.4" fill="#EF4444"/>
    <circle cx="-10" cy="17" r="2.4" fill="#F0B429"/>
    <circle cx="10" cy="17" r="2.4" fill="#F0B429"/>
  </g>

  <!-- Right: Eyebrow, Title, Tagline, Telemetry Pills -->
  <g>
    <!-- Eyebrow Pill -->
    <rect x="290" y="42" width="416" height="28" rx="14" fill="{t["accent_bg"]}" stroke="{t["accent_stroke"]}" stroke-width="1"/>
    <circle cx="306" cy="56" r="4" fill="#EF4444"/>
    <text x="318" y="60.5" font-family="{MONO}" font-size="11.5" font-weight="700" letter-spacing="1.4" fill="{t["accent_text"]}">INTEGRITY HARNESS · EMERGENCY KILLSWITCH</text>

    <!-- Repo Title + Version & Scoped PyPI Pills -->
    <text x="290" y="132" font-family="{SANS}" font-size="48" font-weight="800" letter-spacing="-0.8" fill="{t["text_strong"]}">agent-killswitch</text>

    <rect x="716" y="99" width="84" height="30" rx="8" fill="{t["amber_bg"]}" stroke="{t["amber_stroke"]}" stroke-width="1"/>
    <text x="758" y="119" text-anchor="middle" font-family="{MONO}" font-size="13" font-weight="700" fill="{t["amber_text"]}">v0.3.1</text>

    <rect x="812" y="99" width="244" height="30" rx="8" fill="{t["pill_bg"]}" stroke="{t["pill_stroke"]}" stroke-width="1"/>
    <text x="934" y="119" text-anchor="middle" font-family="{MONO}" font-size="12.5" font-weight="600" fill="{t["text_secondary"]}">PyPI: integrity-killswitch</text>

    <!-- Concise 2-Line SRE Tagline -->
    <text x="290" y="176" font-family="{SANS}" font-size="18" font-weight="500" fill="{t["text_primary"]}">OS process-tree killswitch, 5-IDE fail-closed hooks, and kernel firewall cutoff for AI agents.</text>
    <text x="290" y="206" font-family="{SANS}" font-size="16.5" font-weight="400" fill="{t["text_secondary"]}">Any agent can trip PANIC. Only the human owner in an interactive shell or localhost UI can restore access.</text>

    <!-- Divider -->
    <line x1="290" y1="238" x2="1226" y2="238" stroke="{t["card_stroke"]}" stroke-width="1"/>
  </g>

  <!-- Verified Telemetry Stat Pills -->
{stats_block}
</svg>
'''


def build_architecture(mode: str) -> str:
    t = _theme_tokens(mode)

    stages = [
        ("1 · LOCK", "5-IDE Hooks + state.json", "exit 2 JSON · fail-closed", "#F0B429", t["amber_bg"], t["amber_stroke"], t["amber_text"]),
        ("2 · FREEZE", "POSIX SIGSTOP Tree", "SIGSTOP tree · Win32 plan", "#F97316", t["amber_bg"], t["amber_stroke"], t["amber_text"]),
        ("3 · NET-CUT", "OS Firewall TCP+UDP", "TCP+UDP 80/443 · QUIC cut", "#EF4444", t["accent_bg"], t["accent_stroke"], t["accent_text"]),
        ("4 · HARDEN", "System-Owned ACL", "/etc · ProgramData SIDs", "#DC2626", t["accent_bg"], t["accent_stroke"], t["accent_text"]),
        ("5 · CLOUD PANIC", "Fleet Remote Latch", "integrityharness.dev 15s", "#58A6FF", t["cobalt_bg"], t["cobalt_stroke"], t["cobalt_text"]),
    ]

    stage_parts: list[str] = []
    start_x = 40
    box_w = 216
    gap = 30
    for idx, (badge, title, sub, accent, pill_bg, pill_stroke, pill_txt) in enumerate(stages):
        x = start_x + idx * (box_w + gap)
        stage_parts.append(
            f'  <g transform="translate({x}, 296)">\n'
            f'    <rect width="{box_w}" height="110" rx="12" fill="{t["card_bg"]}" stroke="{t["card_stroke_hi"]}" stroke-width="1.2"/>\n'
            f'    <rect x="0" y="0" width="{box_w}" height="4" rx="2" fill="{accent}"/>\n'
            f'    <rect x="14" y="16" width="128" height="22" rx="6" fill="{pill_bg}" stroke="{pill_stroke}" stroke-width="1"/>\n'
            f'    <text x="24" y="31" font-family="{MONO}" font-size="11" font-weight="700" fill="{pill_txt}">{_esc(badge)}</text>\n'
            f'    <text x="14" y="62" font-family="{SANS}" font-size="14.5" font-weight="700" fill="{t["text_strong"]}">{_esc(title)}</text>\n'
            f'    <text x="14" y="86" font-family="{MONO}" font-size="10.5" fill="{t["text_secondary"]}">{_esc(sub)}</text>\n'
            f'  </g>'
        )
        if idx < len(stages) - 1:
            ax1 = x + box_w + 2
            ax2 = x + box_w + gap - 4
            stage_parts.append(
                f'  <line x1="{ax1}" y1="351" x2="{ax2}" y2="351" stroke="{t["arrow_color"]}" stroke-width="1.8" marker-end="url(#arrow)"/>'
            )

    stages_block = "\n".join(stage_parts)

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 440" width="1280" height="440" role="img" aria-labelledby="title desc">
  <title id="title">agent-killswitch Architecture — OS Process-Ancestry Check &amp; 5-Stage Escalation Ladder</title>
  <desc id="desc">Architecture diagram showing OS process-ancestry caller classification across Windows, Linux, and macOS enforcing tighten-only vs owner-only restore, followed by the 5-stage escalation ladder: LOCK, FREEZE, NET-CUT, HARDEN, and CLOUD PANIC.</desc>
  <defs>
    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="{t["bg_start"]}"/>
      <stop offset="55%" stop-color="{t["bg_mid"]}"/>
      <stop offset="100%" stop-color="{t["bg_end"]}"/>
    </linearGradient>
    <pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse">
      <circle cx="2" cy="2" r="1.05" fill="{t["dot_fill"]}" opacity="{t["dot_opacity"]}"/>
    </pattern>
    <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
      <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="{t["arrow_color"]}"/>
    </marker>
    <marker id="arrow-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
      <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#EF4444"/>
    </marker>
    <marker id="arrow-mint" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
      <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#2DD4A8"/>
    </marker>
  </defs>

  <rect x="1" y="1" width="1278" height="438" rx="18" fill="url(#bg)" stroke="{t["frame_stroke"]}" stroke-width="1.2"/>
  <rect x="2" y="2" width="1276" height="436" rx="17" fill="url(#dots)"/>

  <!-- Header -->
  <text x="40" y="38" font-family="{MONO}" font-size="12" font-weight="700" letter-spacing="1.4" fill="{t["accent_text"]}">LAYER 1 · OS PROCESS-ANCESTRY CALLER VERIFICATION</text>
  <text x="1240" y="38" text-anchor="end" font-family="{MONO}" font-size="11.5" fill="{t["text_dim"]}">ANTI-SPOOFING: --vendor CANNOT DOWNGRADE OS-DETECTED LLM</text>

  <!-- Box 1: Caller Entry -->
  <g transform="translate(40, 58)">
    <rect width="260" height="162" rx="12" fill="{t["card_bg"]}" stroke="{t["card_stroke_hi"]}" stroke-width="1.2"/>
    <text x="18" y="30" font-family="{SANS}" font-size="15" font-weight="700" fill="{t["text_strong"]}">Caller Entrypoint</text>
    <text x="18" y="52" font-family="{MONO}" font-size="11.5" fill="{t["text_secondary"]}">CLI · IDE Hook · MCP stdio</text>
    <rect x="18" y="68" width="224" height="24" rx="6" fill="{t["pill_bg"]}" stroke="{t["pill_stroke"]}" stroke-width="1"/>
    <text x="28" y="84" font-family="{MONO}" font-size="11" fill="{t["text_primary"]}">check --hook-format &lt;ide&gt;</text>
    <rect x="18" y="100" width="224" height="24" rx="6" fill="{t["pill_bg"]}" stroke="{t["pill_stroke"]}" stroke-width="1"/>
    <text x="28" y="116" font-family="{MONO}" font-size="11" fill="{t["text_primary"]}">panic / off / freeze / net-cut</text>
    <rect x="18" y="132" width="224" height="22" rx="6" fill="{t["accent_bg"]}" stroke="{t["accent_stroke"]}" stroke-width="1"/>
    <text x="28" y="147" font-family="{MONO}" font-size="11" font-weight="600" fill="{t["accent_text"]}">resume / on / thaw / net-restore</text>
  </g>

  <line x1="302" y1="139" x2="342" y2="139" stroke="{t["arrow_color"]}" stroke-width="2" marker-end="url(#arrow)"/>

  <!-- Box 2: OS Ancestry Inspector -->
  <g transform="translate(348, 58)">
    <rect width="416" height="162" rx="12" fill="{t["card_bg"]}" stroke="#EF4444" stroke-width="1.5"/>
    <text x="18" y="30" font-family="{SANS}" font-size="15" font-weight="700" fill="{t["text_strong"]}">OS Process-Ancestry Inspector</text>
    <text x="18" y="50" font-family="{MONO}" font-size="11.5" fill="{t["text_secondary"]}">Walks live kernel process tree to PID 1 (zero self-report trust)</text>

    <rect x="18" y="64" width="380" height="26" rx="6" fill="{t["pill_bg"]}" stroke="{t["pill_stroke"]}" stroke-width="1"/>
    <text x="28" y="81" font-family="{MONO}" font-size="10.8" fill="{t["text_primary"]}"><tspan font-weight="700" fill="#58A6FF">Win32:</tspan> CreateToolhelp32Snapshot + MSYS ps + TCP table</text>

    <rect x="18" y="96" width="380" height="26" rx="6" fill="{t["pill_bg"]}" stroke="{t["pill_stroke"]}" stroke-width="1"/>
    <text x="28" y="113" font-family="{MONO}" font-size="10.8" fill="{t["text_primary"]}"><tspan font-weight="700" fill="#2DD4A8">Linux:</tspan> /proc/&lt;pid&gt; stat/exe/cmdline + 2nd-pass check</text>

    <rect x="18" y="128" width="380" height="26" rx="6" fill="{t["pill_bg"]}" stroke="{t["pill_stroke"]}" stroke-width="1"/>
    <text x="28" y="145" font-family="{MONO}" font-size="10.8" fill="{t["text_primary"]}"><tspan font-weight="700" fill="#F0B429">macOS:</tspan> /bin/ps -axo pid,ppid,comm + lsof loopback peer</text>
  </g>

  <!-- Split Arrows to Policy Decisions -->
  <path d="M 766 106 L 816 106" fill="none" stroke="#2DD4A8" stroke-width="2" marker-end="url(#arrow-mint)"/>
  <path d="M 766 174 L 816 174" fill="none" stroke="#EF4444" stroke-width="2" marker-end="url(#arrow-red)"/>

  <!-- Top Right Decision: Tighten-Only -->
  <g transform="translate(822, 58)">
    <rect width="418" height="74" rx="12" fill="{t["card_bg"]}" stroke="{t["mint_stroke"]}" stroke-width="1.3"/>
    <rect x="16" y="14" width="150" height="22" rx="6" fill="{t["mint_bg"]}" stroke="{t["mint_stroke"]}" stroke-width="1"/>
    <text x="26" y="29" font-family="{MONO}" font-size="11" font-weight="700" fill="{t["mint_text"]}">TIGHTEN · ANY CALLER</text>
    <text x="178" y="29" font-family="{MONO}" font-size="11.5" font-weight="700" fill="#2DD4A8">EXIT 0 (LATCHED)</text>
    <text x="16" y="56" font-family="{SANS}" font-size="13" fill="{t["text_secondary"]}">Agents, hooks, MCP, or owner can immediately trip panic / off / freeze.</text>
  </g>

  <!-- Bottom Right Decision: Restore Owner-Only -->
  <g transform="translate(822, 146)">
    <rect width="418" height="74" rx="12" fill="{t["card_bg"]}" stroke="#EF4444" stroke-width="1.4"/>
    <rect x="16" y="14" width="166" height="22" rx="6" fill="{t["accent_bg"]}" stroke="{t["accent_stroke"]}" stroke-width="1"/>
    <text x="26" y="29" font-family="{MONO}" font-size="11" font-weight="700" fill="{t["accent_text"]}">RESTORE · OWNER ONLY</text>
    <text x="194" y="29" font-family="{MONO}" font-size="11.5" font-weight="700" fill="#EF4444">LLM / ORPHAN -&gt; EXIT 3</text>
    <text x="16" y="56" font-family="{SANS}" font-size="13" fill="{t["text_secondary"]}">Detached shells, subagents, and MCP cannot resume, thaw, or uninstall.</text>
  </g>

  <!-- Divider + Layer 2 Header -->
  <line x1="40" y1="246" x2="1240" y2="246" stroke="{t["card_stroke"]}" stroke-width="1"/>
  <text x="40" y="276" font-family="{MONO}" font-size="12" font-weight="700" letter-spacing="1.4" fill="{t["amber_text"]}">LAYER 2 · 5-STAGE ESCALATION LADDER (COOPERATIVE HOOKS -&gt; KERNEL CUTOFF -&gt; FLEET CLOUD PANIC)</text>
  <text x="1240" y="276" text-anchor="end" font-family="{MONO}" font-size="11.5" fill="{t["text_dim"]}">ANTI-LOCKOUT: SSH 22 · DNS 53 · LOOPBACK PRESERVED</text>

  <!-- 5 Escalation Cards -->
{stages_block}
</svg>
'''


def build_demo(mode: str) -> str:
    t = _theme_tokens(mode)

    # Terminal always uses crisp dark slate interior for razor-sharp readability in both themes
    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 380" width="1280" height="380" role="img" aria-labelledby="title desc">
  <title id="title">agent-killswitch Live Terminal Demo — Zero-Arg Status, Panic Gate, and Owner-Only Resume Refusal</title>
  <desc id="desc">Verified CLI output from agent-killswitch showing zero-arg process-tree caller classification as ANTIGRAVITY, Master Panic activation, deploy check refusal with exit 3, and owner-only resume refusal with exit 3.</desc>
  <defs>
    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="{t["bg_start"]}"/>
      <stop offset="55%" stop-color="{t["bg_mid"]}"/>
      <stop offset="100%" stop-color="{t["bg_end"]}"/>
    </linearGradient>
    <pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse">
      <circle cx="2" cy="2" r="1.05" fill="{t["dot_fill"]}" opacity="{t["dot_opacity"]}"/>
    </pattern>
  </defs>

  <rect x="1" y="1" width="1278" height="378" rx="18" fill="url(#bg)" stroke="{t["frame_stroke"]}" stroke-width="1.2"/>
  <rect x="2" y="2" width="1276" height="376" rx="17" fill="url(#dots)"/>

  <!-- Terminal Window Frame -->
  <rect x="28" y="24" width="1224" height="332" rx="14" fill="{t["term_bg"]}" stroke="{t["term_stroke"]}" stroke-width="1.3"/>
  <path d="M 28 38 Q 28 24 42 24 L 1238 24 Q 1252 24 1252 38 L 1252 62 L 28 62 Z" fill="{t["term_bar"]}"/>
  <line x1="28" y1="62" x2="1252" y2="62" stroke="#263042" stroke-width="1"/>

  <!-- Traffic lights -->
  <circle cx="52" cy="43" r="5.5" fill="#EF4444"/>
  <circle cx="72" cy="43" r="5.5" fill="#F0B429"/>
  <circle cx="92" cy="43" r="5.5" fill="#2DD4A8"/>
  <text x="118" y="47" font-family="{MONO}" font-size="12" font-weight="600" fill="#94A3B8">pwsh 7 — agent-killswitch live verification (Win32 · Python 3.12)</text>

  <rect x="1088" y="32" width="144" height="22" rx="6" fill="#0B241E" stroke="#115E59" stroke-width="1"/>
  <text x="1160" y="47" text-anchor="middle" font-family="{MONO}" font-size="10.5" font-weight="700" fill="#5EEAD4">LIVE CAPTURED CLI</text>

  <!-- Terminal Lines (Exact verified output) -->
  <g font-family="{MONO}" font-size="13">
    <!-- Command 1: Zero-arg status -->
    <text x="50" y="90" fill="#64748B">$ <tspan fill="#F8FAFC" font-weight="700">agent-killswitch</tspan><tspan fill="#64748B">   # zero-arg status + live OS process-tree inspection</tspan></text>
    <text x="50" y="112" fill="#94A3B8">  Status:  <tspan fill="#2DD4A8" font-weight="700">[NORMAL: PER-VENDOR POLICY]</tspan>   <tspan fill="#64748B">State: ~/.agent-killswitch/state.json</tspan></text>
    <text x="50" y="133" fill="#94A3B8">  Caller detected as: <tspan fill="#F0B429" font-weight="700">[ANTIGRAVITY]</tspan></text>
    <text x="50" y="154" fill="#94A3B8">  Process chain: <tspan fill="#58A6FF">python.exe &lt;- powershell.exe &lt;- language_server.exe &lt;- antigravity.exe &lt;- explorer.exe</tspan></text>
    <text x="50" y="175" fill="#94A3B8">  Vendors (11): <tspan fill="#E2E8F0">claude · codex · cursor · antigravity · copilot · aider · cline · windsurf · grok · gemini · service</tspan></text>
    <text x="50" y="196" fill="#94A3B8">  Scopes  (5):  <tspan fill="#2DD4A8">secrets · ssh · deploy · git_push · db_write</tspan> <tspan fill="#64748B">[ALL ACTIVE]</tspan></text>

    <line x1="50" y1="212" x2="1228" y2="212" stroke="#1E293B" stroke-width="1" stroke-dasharray="4 4"/>

    <!-- Command 2: Master Panic -->
    <text x="50" y="236" fill="#64748B">$ <tspan fill="#F8FAFC" font-weight="700">agent-killswitch panic --reason "unexpected prod diff"</tspan></text>
    <text x="50" y="257" fill="#EF4444" font-weight="700">  MASTER KILLSWITCH ACTIVATED: ALL AI AGENT ACCESS IS CUT OFF  <tspan fill="#94A3B8" font-weight="400">(Reason: unexpected prod diff)</tspan></text>

    <!-- Command 3: Action Gate Refusal -->
    <text x="50" y="284" fill="#64748B">$ <tspan fill="#F8FAFC" font-weight="700">agent-killswitch check --action deploy --target prod-api</tspan></text>
    <text x="50" y="305" fill="#FCA5A5">  REFUSED BY KILLSWITCH: MASTER PANIC ACTIVE: all AI agent access is blocked (unexpected prod diff)</text>
    <rect x="1156" y="290" width="72" height="20" rx="5" fill="#2B1115" stroke="#7F1D1D" stroke-width="1"/>
    <text x="1192" y="304" text-anchor="middle" font-size="11" font-weight="700" fill="#FCA5A5">exit 3</text>

    <!-- Command 4: Owner-Only Resume Blocked -->
    <text x="50" y="331" fill="#64748B">$ <tspan fill="#F8FAFC" font-weight="700">agent-killswitch resume</tspan><tspan fill="#64748B">   # agent attempts self-restore -&gt; blocked by OS ancestry</tspan></text>
    <text x="50" y="349" fill="#F0B429">  REFUSED: 'resume' restores access and is owner-only (caller detected as antigravity).</text>
    <rect x="1156" y="334" width="72" height="20" rx="5" fill="#2B1115" stroke="#7F1D1D" stroke-width="1"/>
    <text x="1192" y="348" text-anchor="middle" font-size="11" font-weight="700" fill="#FCA5A5">exit 3</text>
  </g>
</svg>
'''


def build_badge(label: str, value: str, value_bg: str) -> str:
    lw = _pill_width(label, 11.0, mono=False, pad_x=10)
    vw = _pill_width(value, 11.0, mono=False, pad_x=10)
    total = lw + vw
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="22" viewBox="0 0 {total} 22" role="img" aria-label="{_esc(label)}: {_esc(value)}">
  <title>{_esc(label)}: {_esc(value)}</title>
  <desc>{_esc(label)} badge showing {_esc(value)}</desc>
  <clipPath id="r">
    <rect width="{total}" height="22" rx="5" fill="#FFFFFF"/>
  </clipPath>
  <g clip-path="url(#r)">
    <rect width="{lw}" height="22" fill="#1E293B"/>
    <rect x="{lw}" width="{vw}" height="22" fill="{value_bg}"/>
  </g>
  <g font-family="{SANS}" font-size="11" font-weight="600" text-anchor="middle">
    <text x="{lw / 2:.1f}" y="15" fill="#E2E8F0">{_esc(label)}</text>
    <text x="{lw + vw / 2:.1f}" y="15" fill="#FFFFFF">{_esc(value)}</text>
  </g>
</svg>
'''


def main() -> int:
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)

    outputs: dict[str, str] = {
        "banner-dark.svg": build_banner("dark"),
        "banner-light.svg": build_banner("light"),
        "architecture-dark.svg": build_architecture("dark"),
        "architecture-light.svg": build_architecture("light"),
        "demo-dark.svg": build_demo("dark"),
        "demo-light.svg": build_demo("light"),
        "badge-license.svg": build_badge("license", "MIT", "#0F766E"),
        "badge-python.svg": build_badge("python", "3.10+", "#1D4ED8"),
        "badge-deps.svg": build_badge("runtime deps", "0 (stdlib)", "#B45309"),
        "badge-tests.svg": build_badge("tests", "66 passed", "#15803D"),
        "badge-platforms.svg": build_badge("platforms", "Win · Linux · macOS", "#B91C1C"),
    }

    for filename, content in outputs.items():
        path = ASSETS_DIR / filename
        path.write_text(content, encoding="utf-8", newline="\n")
        # Immediate XML well-formedness check
        ET.parse(path)  # noqa: S314
        print(f"OK  {path.name} ({len(content)} bytes)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
