"""Unit tests for OS network cutoff, process freeze/thaw, ACL hardening, and panic/resume wiring.

Strictly hermetic: all firewall, ACL, DNS, and signal operations use `--dry-run`
or mocked runners/resolvers/signalers. ZERO live mutations are ever executed.
"""

from __future__ import annotations

import io
import json
import os
import signal
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from agent_killswitch import ancestry, core, network

MOCK_DNS: dict[str, list[str]] = {
    "api.anthropic.com": ["160.79.104.10", "2607:6bc0::10"],
    "api.openai.com": ["172.66.0.243"],
    "generativelanguage.googleapis.com": ["142.250.185.74"],
    "cloudcode-pa.googleapis.com": ["142.250.185.75"],
    "api2.cursor.sh": ["104.18.22.10"],
    "api.githubcopilot.com": ["140.82.112.21"],
    "openrouter.ai": ["104.18.2.115"],
    "api.x.ai": ["104.18.30.15"],
    "api.mistral.ai": ["104.18.31.16"],
    "api.deepseek.com": ["104.18.32.17"],
    "integrity.subnet.zp.ua": ["198.51.100.77", "2001:db8::77"],
    "custom.llm.example": ["203.0.113.55", "127.0.0.1", "::1", "198.51.100.77"],
    "allow.corp.example": ["198.51.100.99"],
    "localhost": ["127.0.0.1", "::1"],
}


def fake_resolver(host: str) -> list[str]:
    return list(MOCK_DNS.get(host, []))


class NetworkCutoffTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.state = self.dir / "state.json"
        self.log = self.dir / "audit.jsonl"
        self._saved_env = {
            k: os.environ.get(k)
            for k in ("AGENT_KILLSWITCH_STATE", "AGENT_KILLSWITCH_LOG")
        }
        os.environ["AGENT_KILLSWITCH_STATE"] = str(self.state)
        os.environ["AGENT_KILLSWITCH_LOG"] = str(self.log)
        self._orig_detect = ancestry.detect_vendor

    def tearDown(self) -> None:
        ancestry.detect_vendor = self._orig_detect
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def as_actor(self, actor: str) -> None:
        ancestry.detect_vendor = lambda *a, **k: actor

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = core.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_anti_lockout_strips_loopback_control_plane_and_allow_host(self) -> None:
        endpoints_file = self.dir / "endpoints.txt"
        endpoints_file.write_text(
            "# custom endpoints\ncustom.llm.example\nintegrity.subnet.zp.ua\nallow.corp.example\n127.0.0.1\n",
            encoding="utf-8",
        )
        resolved = network.resolve_endpoint_sets(
            endpoints_file=endpoints_file,
            allow_hosts=["allow.corp.example"],
            resolver=fake_resolver,
        )
        # Control plane & allow-host must NEVER be in blocked_hosts or blocked IPs
        self.assertNotIn("integrity.subnet.zp.ua", resolved["blocked_hosts"])
        self.assertNotIn("allow.corp.example", resolved["blocked_hosts"])
        self.assertIn("integrity.subnet.zp.ua", resolved["allowed_hosts"])
        self.assertIn("allow.corp.example", resolved["allowed_hosts"])
        self.assertNotIn("127.0.0.1", resolved["blocked_ipv4"])
        self.assertNotIn("::1", resolved["blocked_ipv6"])
        # Even though custom.llm.example resolved to 198.51.100.77 (control plane IP), it must be stripped!
        self.assertNotIn("198.51.100.77", resolved["blocked_ipv4"])
        self.assertIn("203.0.113.55", resolved["blocked_ipv4"])
        self.assertIn("198.51.100.77", resolved["allowed_ipv4"])
        self.assertIn("198.51.100.99", resolved["allowed_ipv4"])

    def test_linux_nftables_plan_apply_status_and_restore(self) -> None:
        recorded: list[tuple[list[str], str | None]] = []

        def mock_runner(cmd, stdin_text):
            recorded.append((list(cmd), stdin_text))
            if cmd[:2] == ["nft", "list"]:
                return network.CommandResult(
                    0,
                    stdout=f"table inet {network.NFT_TABLE_NAME} {{\n  reject with tcp reset\n}}\n",
                )
            return network.CommandResult(0)

        plan = network.net_cut(
            dry_run=True,
            platform_name="linux",
            linux_backend="nftables",
            resolver=fake_resolver,
            runner=mock_runner,
        )
        self.assertTrue(plan.ok)
        self.assertEqual(plan.backend, "nftables")
        self.assertEqual(recorded, [])
        self.assertIn(f"table inet {network.NFT_TABLE_NAME}", plan.ruleset)
        self.assertIn('oifname "lo" accept', plan.ruleset)
        self.assertIn("ip daddr 127.0.0.0/8 accept", plan.ruleset)
        self.assertIn("ip6 daddr ::1 accept", plan.ruleset)
        self.assertIn("tcp dport 22 accept", plan.ruleset)
        self.assertIn("udp dport 53 accept", plan.ruleset)
        self.assertIn("tcp dport 53 accept", plan.ruleset)
        self.assertIn("198.51.100.77", plan.ruleset)
        self.assertIn("160.79.104.10", plan.ruleset)
        self.assertIn("api2.cursor.sh", plan.blocked_hosts)
        self.assertNotIn("api.cursor.sh", plan.blocked_hosts)
        self.assertIn("meta l4proto { tcp, udp } th dport { 80, 443 } reject", plan.ruleset)
        self.assertEqual(plan.rollback_commands, [["nft", "delete", "table", "inet", network.NFT_TABLE_NAME]])

        # Mocked elevated apply
        applied = network.net_cut(
            dry_run=False,
            platform_name="linux",
            linux_backend="nftables",
            resolver=fake_resolver,
            runner=mock_runner,
            elevated=True,
        )
        self.assertTrue(applied.ok)
        self.assertTrue(applied.active)
        self.assertEqual(recorded[0][0], ["nft", "-f", "-"])
        self.assertIn("160.79.104.10", recorded[0][1] or "")

        # Status check (zero-write)
        st = network.net_status(platform_name="linux", linux_backend="nftables", runner=mock_runner)
        self.assertTrue(st.active)
        self.assertEqual(st.commands, [["nft", "list", "table", "inet", network.NFT_TABLE_NAME]])

        # Restore
        restored = network.net_restore(
            dry_run=False,
            platform_name="linux",
            linux_backend="nftables",
            runner=mock_runner,
            elevated=True,
        )
        self.assertTrue(restored.ok)
        self.assertFalse(restored.active)
        self.assertEqual(recorded[-1][0], ["nft", "delete", "table", "inet", network.NFT_TABLE_NAME])

    def test_linux_iptables_fallback(self) -> None:
        plan = network.net_cut(
            dry_run=True,
            platform_name="linux",
            linux_backend="iptables",
            resolver=fake_resolver,
        )
        self.assertTrue(plan.ok)
        self.assertEqual(plan.backend, "iptables")
        joined = "\n".join(" ".join(c) for c in plan.commands)
        self.assertIn(f"iptables -N {network.IPTABLES_CHAIN_NAME}", joined)
        self.assertIn("--dport 22 -j RETURN", joined)
        self.assertIn("--dport 53 -j RETURN", joined)
        self.assertIn("198.51.100.77 -j RETURN", joined)
        self.assertIn("-p tcp -m multiport --dports 80,443 -j REJECT --reject-with tcp-reset", joined)
        self.assertIn("-p udp -m multiport --dports 80,443 -j REJECT --reject-with icmp-port-unreachable", joined)
        self.assertIn("-p udp -m multiport --dports 80,443 -j REJECT --reject-with icmp6-port-unreachable", joined)
        self.assertIn(f"ip6tables -N {network.IPTABLES_CHAIN_NAME}", joined)
        self.assertIn(["iptables", "-X", network.IPTABLES_CHAIN_NAME], plan.rollback_commands)

    def test_windows_netsh_tcp_udp_and_localized_powershell_status_restore(self) -> None:
        plan = network.net_cut(
            dry_run=True,
            platform_name="windows",
            block_binaries=[r"C:\Tools\claude.exe"],
            resolver=fake_resolver,
        )
        self.assertTrue(plan.ok)
        self.assertEqual(plan.backend, "netsh")
        joined = "\n".join(" ".join(c) for c in plan.commands)
        self.assertIn(f"name={network.WINDOWS_RULE_PREFIX}IPv4_TCP_1", joined)
        self.assertIn(f"name={network.WINDOWS_RULE_PREFIX}IPv4_UDP_1", joined)
        self.assertIn(f"name={network.WINDOWS_RULE_PREFIX}IPv6_TCP_1", joined)
        self.assertIn(f"name={network.WINDOWS_RULE_PREFIX}IPv6_UDP_1", joined)
        self.assertIn(f"name={network.WINDOWS_RULE_PREFIX}Bin_TCP_1", joined)
        self.assertIn(f"name={network.WINDOWS_RULE_PREFIX}Bin_UDP_1", joined)
        self.assertIn("protocol=TCP", joined)
        self.assertIn("protocol=UDP", joined)
        self.assertIn("remoteport=80,443", joined)
        self.assertNotIn("198.51.100.77", joined)
        self.assertNotIn("127.0.0.1", joined)

        # Locale-independent PowerShell Get-NetFirewallRule output (works on EN/RU/UK/DE/FR Windows)
        sample_ps_out = (
            "AgentKillswitch_Block_IPv4_TCP_1\n"
            "AgentKillswitch_Block_IPv4_UDP_1\n"
            "AgentKillswitch_Block_Bin_TCP_1\n"
        )
        calls: list[list[str]] = []

        def mock_win_runner(cmd, _stdin):
            calls.append(list(cmd))
            joined_cmd = " ".join(cmd)
            if "Get-NetFirewallRule" in joined_cmd:
                return network.CommandResult(0, stdout=sample_ps_out)
            return network.CommandResult(0)

        st = network.net_status(platform_name="windows", runner=mock_win_runner)
        self.assertTrue(st.active)
        self.assertEqual(st.backend, "powershell-netfirewall")
        self.assertTrue(any("Get-NetFirewallRule" in " ".join(c) for c in st.commands))
        self.assertEqual(
            st.active_rules,
            [
                "AgentKillswitch_Block_IPv4_TCP_1",
                "AgentKillswitch_Block_IPv4_UDP_1",
                "AgentKillswitch_Block_Bin_TCP_1",
            ],
        )

        rest = network.net_restore(dry_run=False, platform_name="windows", runner=mock_win_runner, elevated=True)
        self.assertTrue(rest.ok)
        self.assertTrue(any("Remove-NetFirewallRule" in " ".join(c) for c in calls))

    def test_macos_pf_anchor_plan_status_and_restore(self) -> None:
        plan = network.net_cut(dry_run=True, platform_name="macos", resolver=fake_resolver)
        self.assertTrue(plan.ok)
        self.assertEqual(plan.backend, "pf")
        self.assertEqual(plan.commands, [["pfctl", "-a", network.MACOS_PF_ANCHOR, "-f", "-"]])
        self.assertEqual(plan.rollback_commands, [["pfctl", "-a", network.MACOS_PF_ANCHOR, "-F", "all"]])
        self.assertIn("pass out quick on lo0 all", plan.ruleset)
        self.assertIn("pass out quick proto tcp to any port 22", plan.ruleset)
        self.assertIn("pass out quick proto { tcp, udp } to any port 53", plan.ruleset)
        self.assertIn("table <ak_allow>", plan.ruleset)
        self.assertIn("block return out quick proto { tcp, udp } to <ak_block> port { 80, 443 }", plan.ruleset)

        def mock_pf_runner(cmd, _stdin):
            if "-sr" in cmd:
                return network.CommandResult(0, stdout="block return-rst out quick proto tcp to <ak_block>\n")
            return network.CommandResult(0)

        st = network.net_status(platform_name="macos", runner=mock_pf_runner)
        self.assertTrue(st.active)

    def test_invalid_hostname_rejected_against_injection(self) -> None:
        with self.assertRaises(ValueError):
            network.validate_endpoint("api.openai.com; rm -rf /")
        with self.assertRaises(ValueError):
            network.validate_endpoint("evil\naccept")

    def test_net_restore_refused_for_llm_callers(self) -> None:
        self.as_actor("claude")
        rc, _, err = self._run_cli(["net-restore", "--dry-run"])
        self.assertEqual(rc, core.EXIT_REFUSED)
        self.assertIn("REFUSED", err)

        self.as_actor("owner")
        with mock.patch.object(
            network,
            "net_restore",
            return_value=network.NetworkPlan(action="net-restore", platform="linux", backend="nftables", dry_run=True),
        ):
            rc_ok, out_ok, _ = self._run_cli(["net-restore", "--dry-run", "--json"])
        self.assertEqual(rc_ok, 0)
        self.assertEqual(json.loads(out_ok)["action"], "net-restore")


class FreezeAndThawTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self._saved_env = {
            k: os.environ.get(k)
            for k in ("AGENT_KILLSWITCH_STATE", "AGENT_KILLSWITCH_LOG")
        }
        os.environ["AGENT_KILLSWITCH_STATE"] = str(self.dir / "state.json")
        os.environ["AGENT_KILLSWITCH_LOG"] = str(self.dir / "audit.jsonl")
        self._orig_detect = ancestry.detect_vendor

    def tearDown(self) -> None:
        ancestry.detect_vendor = self._orig_detect
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def as_actor(self, actor: str) -> None:
        ancestry.detect_vendor = lambda *a, **k: actor

    def _sample_procs(self) -> list[network.ProcessRecord]:
        return [
            network.ProcessRecord(pid=1, ppid=0, name="systemd", cmdline="/sbin/init"),
            network.ProcessRecord(pid=100, ppid=1, name="gnome-terminal-server", cmdline="gnome-terminal-server"),
            network.ProcessRecord(pid=200, ppid=100, name="bash", cmdline="/bin/bash"),
            network.ProcessRecord(pid=300, ppid=200, name="python", cmdline="python -m agent_killswitch freeze"),
            network.ProcessRecord(
                pid=401,
                ppid=200,
                name="node",
                cmdline="node /usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js",
            ),
            network.ProcessRecord(pid=402, ppid=1, name="codex", cmdline="/usr/local/bin/codex --approval-mode full"),
            network.ProcessRecord(pid=403, ppid=1, name="cursor", cmdline="/opt/cursor/cursor --agent"),
            network.ProcessRecord(pid=404, ppid=200, name="bash", cmdline="bash -c 'echo claude'"),
            network.ProcessRecord(pid=405, ppid=1, name="sshd", cmdline="/usr/sbin/sshd -D"),
        ]

    def test_posix_freeze_and_thaw_excludes_self_parents_shells_and_terminals(self) -> None:
        sent: list[tuple[int, int]] = []

        def fake_kill(pid: int, sig: int) -> None:
            sent.append((pid, sig))

        res = network.freeze_or_thaw_agents(
            thaw=False,
            dry_run=False,
            platform_name="linux",
            process_table=self._sample_procs(),
            current_pid=300,
            signaler=fake_kill,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["supported"])
        frozen_pids = [item["pid"] for item in res["affected"]]
        self.assertEqual(sorted(frozen_pids), [401, 402, 403])
        # Never touches self (300), parent bash (200), owner terminal (100), bash -c echo claude (404), or sshd (405)
        for safe_pid in (1, 100, 200, 300, 404, 405):
            self.assertNotIn(safe_pid, frozen_pids)
        expected_stop = getattr(signal, "SIGSTOP", 19)
        self.assertEqual(sent, [(401, expected_stop), (402, expected_stop), (403, expected_stop)])

        # Vendor-filtered thaw
        sent.clear()
        thaw_res = network.freeze_or_thaw_agents(
            thaw=True,
            vendor_filter="claude",
            dry_run=False,
            platform_name="linux",
            process_table=self._sample_procs(),
            current_pid=300,
            signaler=fake_kill,
        )
        self.assertTrue(thaw_res["ok"])
        self.assertEqual([item["pid"] for item in thaw_res["affected"]], [401])
        expected_cont = getattr(signal, "SIGCONT", 18)
        self.assertEqual(sent, [(401, expected_cont)])

    def test_freeze_precision_ignores_arbitrary_args_and_includes_posix_children(self) -> None:
        procs = [
            *self._sample_procs(),
            # False-positive traps: arbitrary CLI args mentioning LLM names MUST NOT match!
            network.ProcessRecord(pid=450, ppid=200, name="vim", cmdline="vim claude.md"),
            network.ProcessRecord(pid=451, ppid=200, name="grep", cmdline="grep -rn cursor /etc"),
            network.ProcessRecord(pid=452, ppid=200, name="python", cmdline="python /home/user/app.py --model claude"),
            # Descendant child process spawned by claude (401) -> MUST be included on POSIX!
            network.ProcessRecord(pid=460, ppid=401, name="bash", cmdline="bash -c 'npm run deploy'"),
            network.ProcessRecord(pid=461, ppid=460, name="curl", cmdline="curl https://prod.example"),
        ]
        sent: list[tuple[int, int]] = []
        res = network.freeze_or_thaw_agents(
            thaw=False,
            vendor_filter="claude",
            dry_run=False,
            platform_name="linux",
            process_table=procs,
            current_pid=300,
            signaler=lambda pid, sig: sent.append((pid, sig)),
        )
        self.assertTrue(res["ok"])
        frozen_pids = sorted(item["pid"] for item in res["affected"])
        self.assertEqual(frozen_pids, [401, 460, 461])
        for safe_pid in (450, 451, 452):
            self.assertNotIn(safe_pid, frozen_pids)

    def test_windows_freeze_returns_honest_unsupported_live_and_ok_dry_run(self) -> None:
        win_procs = [
            network.ProcessRecord(pid=10, ppid=4, name="explorer.exe", cmdline="explorer.exe"),
            network.ProcessRecord(pid=20, ppid=10, name="windowsterminal.exe", cmdline="windowsterminal.exe"),
            network.ProcessRecord(pid=30, ppid=20, name="pwsh.exe", cmdline="pwsh.exe"),
            network.ProcessRecord(pid=40, ppid=30, name="python.exe", cmdline="python.exe"),
            network.ProcessRecord(pid=501, ppid=10, name="claude.exe", cmdline="claude.exe"),
        ]
        # Live freeze on Windows MUST honestly report ok=False, supported=False
        res_live = network.freeze_or_thaw_agents(
            thaw=False,
            dry_run=False,
            platform_name="windows",
            process_table=win_procs,
            current_pid=40,
        )
        self.assertFalse(res_live["ok"])
        self.assertFalse(res_live["supported"])
        self.assertEqual([m["pid"] for m in res_live["matched"]], [501])
        self.assertTrue(any("pssuspend 501" in cmd for cmd in res_live["safe_plan_commands"]))

        # Dry-run on Windows returns ok=True, supported=False
        res_dry = network.freeze_or_thaw_agents(
            thaw=False,
            dry_run=True,
            platform_name="windows",
            process_table=win_procs,
            current_pid=40,
        )
        self.assertTrue(res_dry["ok"])
        self.assertFalse(res_dry["supported"])

    def test_thaw_cli_refused_for_llm_caller(self) -> None:
        self.as_actor("codex")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = core.main(["thaw", "--dry-run"])
        self.assertEqual(rc, core.EXIT_REFUSED)
        self.assertIn("REFUSED", err.getvalue())


class HardenAndPanicWiringTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.state = self.dir / "state.json"
        self.log = self.dir / "audit.jsonl"
        self._saved_env = {
            k: os.environ.get(k)
            for k in ("AGENT_KILLSWITCH_STATE", "AGENT_KILLSWITCH_LOG")
        }
        os.environ["AGENT_KILLSWITCH_STATE"] = str(self.state)
        os.environ["AGENT_KILLSWITCH_LOG"] = str(self.log)
        self._orig_detect = ancestry.detect_vendor

    def tearDown(self) -> None:
        ancestry.detect_vendor = self._orig_detect
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def as_actor(self, actor: str) -> None:
        ancestry.detect_vendor = lambda *a, **k: actor

    def test_harden_dry_run_linux_macos_and_windows_default_system_paths_and_sids(self) -> None:
        # Default target (None) uses system-owned root directories on POSIX and Windows!
        lin = network.harden_state(None, dry_run=True, platform_name="linux")
        self.assertTrue(lin["ok"])
        self.assertEqual(lin["state_file"], "/etc/agent-killswitch/state.json")
        self.assertIn(["chown", "root:root", "/etc/agent-killswitch"], lin["commands"])
        self.assertIn(["chmod", "0755", "/etc/agent-killswitch"], lin["commands"])
        self.assertIn(["chown", "root:root", "/etc/agent-killswitch/state.json"], lin["commands"])
        self.assertIn(["chmod", "0644", "/etc/agent-killswitch/state.json"], lin["commands"])
        self.assertTrue(len(lin["rollback_commands"]) >= 1)

        mac = network.harden_state(None, dry_run=True, platform_name="macos")
        self.assertTrue(mac["ok"])
        self.assertEqual(mac["state_file"], "/etc/agent-killswitch/state.json")
        self.assertIn(["chown", "root:wheel", "/etc/agent-killswitch/state.json"], mac["commands"])

        win = network.harden_state(None, dry_run=True, platform_name="windows")
        self.assertTrue(win["ok"])
        self.assertEqual(win["state_file"], r"C:\ProgramData\agent-killswitch\state.json")
        joined_win = "\n".join(" ".join(c) for c in win["commands"])
        self.assertIn("icacls", joined_win)
        # Universal locale-independent Windows SIDs (NO English BUILTIN\Administrators!)
        self.assertIn("*S-1-5-32-544:(OI)(CI)F", joined_win)
        self.assertIn("*S-1-5-18:(OI)(CI)F", joined_win)
        self.assertIn("*S-1-5-32-545:(OI)(CI)RX", joined_win)
        self.assertNotIn("BUILTIN\\Administrators", joined_win)
        self.assertNotIn("BUILTIN\\Users", joined_win)

        # CLI `harden --dry-run --json` without --state uses system default (not AGENT_KILLSWITCH_STATE)
        out = io.StringIO()
        with redirect_stdout(out):
            rc_cli = core.main(["harden", "--dry-run", "--json"])
        self.assertEqual(rc_cli, 0)
        cli_payload = json.loads(out.getvalue())
        self.assertEqual(cli_payload["state_file"], network.default_hardened_state_path())

        # Non-elevated live apply refuses cleanly
        unpriv = network.harden_state(self.state, dry_run=False, platform_name="linux", elevated=False)
        self.assertFalse(unpriv["ok"])
        self.assertIn("Elevation required", unpriv["error"])

    def test_panic_and_resume_network_freeze_wiring(self) -> None:
        self.as_actor("owner")
        # Dry-run panic --network --freeze does NOT create state.json
        with (
            mock.patch.object(
                network,
                "net_cut",
                return_value=network.NetworkPlan(action="net-cut", platform="linux", backend="nftables", dry_run=True),
            ) as mock_cut,
            mock.patch.object(
                network,
                "freeze_or_thaw_agents",
                return_value={
                    "action": "freeze",
                    "platform": "linux",
                    "supported": True,
                    "dry_run": True,
                    "ok": True,
                    "signal": "SIGSTOP",
                    "matched": [],
                    "affected": [],
                    "failed": [],
                },
            ) as mock_freeze,
        ):
            out = io.StringIO()
            with redirect_stdout(out):
                rc = core.main(["panic", "--network", "--freeze", "--dry-run", "--reason", "drill"])
            self.assertEqual(rc, 0)
            self.assertFalse(self.state.exists())
            mock_cut.assert_called_once()
            mock_freeze.assert_called_once()

        # Live mocked panic --network --freeze activates Master Panic + invokes both hooks
        with (
            mock.patch.object(
                network,
                "net_cut",
                return_value=network.NetworkPlan(
                    action="net-cut", platform="linux", backend="nftables", dry_run=False, active=True
                ),
            ) as mock_cut,
            mock.patch.object(
                network,
                "freeze_or_thaw_agents",
                return_value={
                    "action": "freeze",
                    "platform": "linux",
                    "supported": True,
                    "dry_run": False,
                    "ok": True,
                    "signal": "SIGSTOP",
                    "matched": [],
                    "affected": [],
                    "failed": [],
                },
            ) as mock_freeze,
        ):
            out = io.StringIO()
            with redirect_stdout(out):
                rc = core.main(["panic", "--network", "--freeze", "--reason", "real test"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(self.state.read_text(encoding="utf-8"))["master_panic"])
            mock_cut.assert_called_once()
            mock_freeze.assert_called_once()

        # LLM caller CANNOT run resume --network --thaw
        self.as_actor("claude")
        err = io.StringIO()
        with redirect_stderr(err):
            rc_refused = core.main(["resume", "--network", "--thaw"])
        self.assertEqual(rc_refused, core.EXIT_REFUSED)
        self.assertTrue(json.loads(self.state.read_text(encoding="utf-8"))["master_panic"])

        # Owner CAN run resume --network --thaw
        self.as_actor("owner")
        with (
            mock.patch.object(
                network,
                "net_restore",
                return_value=network.NetworkPlan(
                    action="net-restore", platform="linux", backend="nftables", dry_run=False, active=False
                ),
            ) as mock_restore,
            mock.patch.object(
                network,
                "freeze_or_thaw_agents",
                return_value={
                    "action": "thaw",
                    "platform": "linux",
                    "supported": True,
                    "dry_run": False,
                    "ok": True,
                    "signal": "SIGCONT",
                    "matched": [],
                    "affected": [],
                    "failed": [],
                },
            ) as mock_thaw,
        ):
            out = io.StringIO()
            with redirect_stdout(out):
                rc_res = core.main(["resume", "--network", "--thaw"])
            self.assertEqual(rc_res, 0)
            self.assertFalse(json.loads(self.state.read_text(encoding="utf-8"))["master_panic"])
            mock_restore.assert_called_once()
            mock_thaw.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)
