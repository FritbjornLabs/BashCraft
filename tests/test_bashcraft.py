"""
Unit tests for BashCraft carrier and FritShield Unity plugin.
"""

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from bashcraft.carrier import CLICarrier, CarrierType, detect_available_carriers
from bashcraft.plugin import BashCraftPlugin, BashCraftSecurityError


class MockSkillExecutor:
    """Simulates FritShield Unity's SkillExecutor."""

    def __init__(self):
        self.catalog = {}
        self.requested = []

    def request_skill(self, skill_id, params, requested_by, reason):
        req = {
            "skill_id": skill_id,
            "params": params,
            "requested_by": requested_by,
            "reason": reason,
        }
        self.requested.append(req)
        return {
            "ok": True,
            "status": "approval_required",
            "approval": {
                "approval_id": "apr-mock-123456",
                "title": "BashCraft Carrier: Execute Managed Command",
                "risk": "privileged",
                "command_preview": params.get("cmd"),
                "reason": reason,
                "requested_by": requested_by,
            },
        }


class TestBashCraft(unittest.TestCase):
    def test_carrier_detection_and_formatting(self):
        carriers = detect_available_carriers()
        self.assertIn(CarrierType.BASH, carriers)
        self.assertTrue(carriers[CarrierType.BASH].available)

        c = CLICarrier(preferred_carrier=CarrierType.BASH)
        self.assertEqual(c.active_carrier, CarrierType.BASH)
        argv = c.format_command("uname -a", requires_root=False)
        self.assertEqual(argv, ["/bin/bash", "-c", "uname -a"])

        root_argv = c.format_command("apt update", requires_root=True)
        self.assertEqual(root_argv, ["pkexec", "/bin/bash", "-c", "apt update"])

    def test_carrier_prefers_antigravity_agy_with_opencode_fallback(self):
        from unittest.mock import patch
        from bashcraft.carrier import CarrierInfo

        both = {
            CarrierType.ANTIGRAVITY: CarrierInfo(CarrierType.ANTIGRAVITY, "/usr/local/bin/agy", True),
            CarrierType.OPENCODE: CarrierInfo(CarrierType.OPENCODE, "/snap/bin/opencode", True),
            CarrierType.BASH: CarrierInfo(CarrierType.BASH, "/bin/bash", True),
        }
        with patch("bashcraft.carrier.detect_available_carriers", return_value=both):
            c = CLICarrier()
            self.assertEqual(c.active_carrier, CarrierType.ANTIGRAVITY)
            self.assertEqual(c.format_command("diagnose host"), ["/usr/local/bin/agy", "-p", "diagnose host"])

        opencode_only = {
            CarrierType.ANTIGRAVITY: CarrierInfo(CarrierType.ANTIGRAVITY, None, False),
            CarrierType.OPENCODE: CarrierInfo(CarrierType.OPENCODE, "/snap/bin/opencode", True),
            CarrierType.BASH: CarrierInfo(CarrierType.BASH, "/bin/bash", True),
        }
        with patch("bashcraft.carrier.detect_available_carriers", return_value=opencode_only):
            c2 = CLICarrier()
            self.assertEqual(c2.active_carrier, CarrierType.OPENCODE)
            self.assertEqual(c2.format_command("diagnose host"), ["/snap/bin/opencode", "run", "diagnose host"])

    def test_security_validation_blocks_dangerous_patterns(self):
        plugin = BashCraftPlugin()
        with self.assertRaises(BashCraftSecurityError):
            plugin.validate_command(";rm -rf /")
        with self.assertRaises(BashCraftSecurityError):
            plugin.validate_command("dd if=/dev/zero of=/dev/sda")
        with self.assertRaises(BashCraftSecurityError):
            plugin.validate_command("")

    def test_unity_integration_queues_approval(self):
        executor = MockSkillExecutor()
        plugin = BashCraftPlugin(skill_executor=executor)

        # Incoming command from mobile phone or node
        res = plugin.request_command_execution(
            "systemctl restart nginx",
            source_node="phone-pixel7",
            reason="Software upgrade deployment",
            requires_root=True,
        )

        self.assertEqual(res["status"], "approval_required")
        self.assertEqual(len(executor.requested), 1)
        req = executor.requested[0]
        self.assertEqual(req["skill_id"], "bashcraft_exec")
        self.assertEqual(req["params"]["cmd"], "systemctl restart nginx")
        self.assertEqual(req["requested_by"], "node:phone-pixel7")
        self.assertEqual(res["approval"]["approval_id"], "apr-mock-123456")

    def test_standalone_queuing_without_executor(self):
        plugin = BashCraftPlugin()
        res = plugin.request_command_execution(
            "echo hello",
            source_node="laptop-01",
            reason="Diagnostic check",
        )
        self.assertEqual(res["status"], "approval_required")
        self.assertIn("laptop-01", res["approval"]["source_node"])

    def test_cli_main(self):
        from bashcraft.cli import main
        rc = main(["status"])
        self.assertEqual(rc, 0)


class TestRemoteAdminIntervention(unittest.TestCase):
    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.ledger = self.tmp_dir / "remote_admin_ledger.jsonl"
        self.state = self.tmp_dir / "remote_admin_sessions.json"
        self.snapshot = self.tmp_dir / "hive_snapshot.json"

    def tearDown(self):
        self._tmp.cleanup()

    def _make_mgr(self):
        from bashcraft.remote_admin import RemoteAdminManager
        return RemoteAdminManager(
            audit_ledger_path=self.ledger,
            state_file_path=self.state,
            hive_snapshot_path=self.snapshot,
        )

    def test_lan_target_and_injection_validation(self):
        from bashcraft.remote_admin import RemoteAdminError, validate_lan_target, validate_remote_command

        self.assertEqual(validate_lan_target("192.168.1.42"), "192.168.1.42")
        self.assertEqual(validate_lan_target("10.0.0.5"), "10.0.0.5")
        self.assertEqual(validate_lan_target("aaron-laptop.local"), "aaron-laptop.local")

        # Reject public IP, public FQDN, SSH option injection, and whitespace
        for bad in ("8.8.8.8", "evil.example.com", "-oProxyCommand=id", "user@192.168.1.5", "192.168.1.5;id"):
            with self.assertRaises(RemoteAdminError, msg=f"Should reject {bad!r}"):
                validate_lan_target(bad)

        # Pull-only boundary & destructive patterns blocked
        for bad_cmd in ("git push origin main", "./release.sh", "sync-all-repos.py --sync", "rm -rf /", "mkfs.ext4 /dev/sda"):
            with self.assertRaises(RemoteAdminError, msg=f"Should reject {bad_cmd!r}"):
                validate_remote_command(bad_cmd)

        self.assertEqual(validate_remote_command("systemctl status fritnet-client-ai"), "systemctl status fritnet-client-ai")

    def test_resolve_peer_ip_from_hive_snapshot(self):
        import json
        from bashcraft.remote_admin import resolve_node_target

        self.snapshot.write_text(
            json.dumps({
                "connected_nodes": [
                    {"node_id": "aaron-HP-Laptop-14-fq0xxx", "hostname": "aaron-HP-Laptop-14-fq0xxx", "peer_ip": "192.168.1.77"}
                ]
            }),
            encoding="utf-8",
        )
        host, src = resolve_node_target("aaron-HP-Laptop-14-fq0xxx", hive_snapshot_path=self.snapshot)
        self.assertEqual(host, "192.168.1.77")
        self.assertEqual(src, "hive_snapshot_peer_ip")

        # Fallback to mDNS for unknown node
        host2, src2 = resolve_node_target("other-node", hive_snapshot_path=self.snapshot)
        self.assertEqual(host2, "other-node.local")
        self.assertEqual(src2, "mdns_fallback")

    def test_lease_lifecycle_human_only_approval_expiry_and_audit_chain(self):
        from bashcraft.remote_admin import RemoteAdminError

        mgr = self._make_mgr()
        lease = mgr.request_intervention(
            "aaron-HP-Laptop-14-fq0xxx",
            host_target="192.168.1.77",
            ssh_user="aaron",
            ttl_minutes=10,
            reason="AI recovery failed on client daemon",
            requested_by="ai:unity_router",
            now=1000.0,
        )
        self.assertEqual(lease.status, "pending_approval")
        self.assertTrue(lease.ai_recommended)

        # Unapproved session cannot launch
        with self.assertRaises(RemoteAdminError):
            mgr.launch_interactive_terminal(lease.session_id, dry_run=True, now=1001.0)

        # AI cannot self-approve
        with self.assertRaises(RemoteAdminError):
            mgr.approve_session(lease.session_id, approved_by="ai:ollama", now=1002.0)

        # Human approves
        approved = mgr.approve_session(lease.session_id, approved_by="host_operator", now=1005.0)
        self.assertEqual(approved.status, "active")
        self.assertEqual(approved.expires_at, 1605.0)

        # Dry-run interactive launch builds strict key-only SSH argv
        launch = mgr.launch_interactive_terminal(lease.session_id, dry_run=True, now=1010.0)
        self.assertTrue(launch["ok"])
        argv = launch["argv"]
        self.assertIn("PubkeyAuthentication=yes", argv)
        self.assertIn("PasswordAuthentication=no", argv)
        self.assertIn("--", argv)
        self.assertIn("aaron@192.168.1.77", argv)

        # Dry-run one-shot command builds BatchMode=yes SSH argv
        cmd_res = mgr.execute_remote_command(
            lease.session_id, "systemctl status fritnet-client-ai", dry_run=True, now=1015.0
        )
        self.assertTrue(cmd_res["ok"])
        self.assertIn("BatchMode=yes", cmd_res["argv"])

        # After TTL passes, lease automatically expires and refuses further execution
        with self.assertRaises(RemoteAdminError):
            mgr.execute_remote_command(lease.session_id, "uptime", dry_run=True, now=1700.0)
        self.assertEqual(mgr.get_session(lease.session_id, now=1700.0).status, "expired")

        # Audit chain verifies cleanly
        ok, count, _msg = mgr.verify_audit_chain()
        self.assertTrue(ok)
        self.assertGreaterEqual(count, 5)

        # Tampering breaks the hash chain
        text = self.ledger.read_text(encoding="utf-8")
        self.ledger.write_text(text.replace("aaron-HP-Laptop-14-fq0xxx", "tampered-node", 1), encoding="utf-8")
        ok_tampered, _, _ = mgr.verify_audit_chain()
        self.assertFalse(ok_tampered)

    def test_plugin_routes_remote_intervention_to_unity_executor(self):
        executor = MockSkillExecutor()
        mgr = self._make_mgr()
        plugin = BashCraftPlugin(skill_executor=executor, remote_admin=mgr)

        res = plugin.request_remote_intervention(
            "laptop-01",
            host_target="192.168.1.55",
            ssh_user="admin",
            ttl_minutes=15,
            reason="Manual recovery after failed suite update",
        )
        self.assertEqual(res["status"], "approval_required")
        self.assertEqual(len(executor.requested), 1)
        self.assertEqual(executor.requested[0]["skill_id"], "bashcraft_remote_terminal")
        self.assertEqual(executor.requested[0]["params"]["host_target"], "192.168.1.55")
        self.assertIn("session", res)

        # Revocation works cleanly
        rev = plugin.revoke_remote_intervention(res["session"]["session_id"])
        self.assertTrue(rev["ok"])
        self.assertEqual(rev["session"]["status"], "revoked")

    def test_launch_tunnel_console_builds_popup_cmd_window_argv(self):
        from unittest.mock import patch
        from bashcraft.remote_admin import detect_terminal_emulator

        mgr = self._make_mgr()
        lease = mgr.request_intervention(
            "aaron-HP-Laptop-14-fq0xxx",
            host_target="192.168.12.115",
            ssh_user="aaron",
            ttl_minutes=15,
            reason="Pop-up specialized tunnel test",
            now=2000.0,
        )
        mgr.approve_session(lease.session_id, approved_by="host_operator", now=2005.0)

        with patch("bashcraft.remote_admin.shutil.which", side_effect=lambda name: "/usr/bin/ptyxis" if name == "ptyxis" else None):
            det = detect_terminal_emulator()
            self.assertIsNotNone(det)
            self.assertEqual(det[0], "/usr/bin/ptyxis")
            self.assertEqual(det[1], ["-s", "-T", "{title}", "--"])

            launch = mgr.launch_tunnel_console(lease.session_id, dry_run=True, now=2010.0)
            self.assertTrue(launch["ok"])
            self.assertEqual(launch["mode"], "popup_tunnel_window")
            argv = launch["argv"]
            self.assertEqual(argv[0], "/usr/bin/ptyxis")
            self.assertIn("-s", argv)
            self.assertIn("--", argv)
            self.assertIn("tunnel", argv)
            self.assertIn(lease.session_id, argv)
            # Underlying ssh_argv still strictly enforces key-only LAN auth
            self.assertIn("PubkeyAuthentication=yes", launch["ssh_argv"])
            self.assertIn("PasswordAuthentication=no", launch["ssh_argv"])

    def test_tunnel_shell_commands_guardrails_ai_copilot_and_revocation(self):
        from unittest.mock import MagicMock, patch
        from bashcraft.tunnel_shell import BashCraftTunnelShell

        mgr = self._make_mgr()
        lease = mgr.request_intervention(
            "aaron-HP-Laptop-14-fq0xxx",
            host_target="192.168.12.115",
            ssh_user="aaron",
            ttl_minutes=15,
            reason="Interactive tunnel shell test",
        )
        mgr.approve_session(lease.session_id, approved_by="host_operator")

        outputs = []
        shell = BashCraftTunnelShell(
            mgr,
            lease.session_id,
            ollama_url="http://127.0.0.1:1/unreachable",
            output_fn=outputs.append,
        )

        # Help and status work without touching network
        self.assertTrue(shell.handle_line(":help"))
        self.assertTrue(any(":kernel" in o and ":local" in o for o in outputs))
        self.assertTrue(shell.handle_line(":status"))
        self.assertTrue(any(lease.session_id in o for o in outputs))

        # Pull-only boundary & destructive commands blocked for both remote and :local
        outputs.clear()
        self.assertTrue(shell.handle_line("git push origin main"))
        self.assertTrue(any("BLOCKED" in o for o in outputs))
        outputs.clear()
        self.assertTrue(shell.handle_line(":local ./release.sh"))
        self.assertTrue(any("BLOCKED" in o for o in outputs))

        # Remote kernel preset invokes multiplexed key-only SSH and logs audit entry
        mock_proc = MagicMock(returncode=0, stdout="Linux aaron-HP 6.14.0\n", stderr="")
        with patch("bashcraft.tunnel_shell.subprocess.run", return_value=mock_proc) as m_run:
            outputs.clear()
            self.assertTrue(shell.handle_line(":kernel"))
            called_argv = m_run.call_args[0][0]
            self.assertIn("PubkeyAuthentication=yes", called_argv)
            self.assertIn("ControlMaster=auto", called_argv)
            self.assertIn("--", called_argv)
            self.assertIn("aaron@192.168.12.115", called_argv)
            self.assertTrue(any("Linux aaron-HP" in o for o in outputs))

        # AI Co-Pilot deterministic fallback suggests concrete runnable commands
        outputs.clear()
        self.assertTrue(shell.handle_line(":ai check node health"))
        self.assertTrue(len(shell._ai_suggestions) >= 1)
        self.assertTrue(any("AI Co-Pilot" in o for o in outputs))

        # External revocation immediately stops further execution in tunnel shell
        mgr.revoke_session(lease.session_id, revoked_by="hud_operator")
        outputs.clear()
        self.assertFalse(shell.handle_line("uptime"))
        self.assertTrue(any("SESSION ENDED" in o for o in outputs))

    def test_tunnel_shell_persists_remote_cwd_and_auto_tty_for_sudo(self):
        from unittest.mock import MagicMock, patch
        from bashcraft.tunnel_shell import BashCraftTunnelShell

        mgr = self._make_mgr()
        lease = mgr.request_intervention(
            "aaron-HP-Laptop-14-fq0xxx",
            host_target="192.168.12.115",
            ssh_user="aaron",
            ttl_minutes=15,
            reason="Stateful CWD test",
        )
        mgr.approve_session(lease.session_id, approved_by="host_operator")

        outputs = []
        shell = BashCraftTunnelShell(mgr, lease.session_id, output_fn=outputs.append)
        shell.remote_home = "/home/aaron"
        shell.remote_cwd = "/home/aaron"

        def _fake_ssh(argv, **kwargs):
            # Extract sentinel marker from the wrapped remote command and simulate cd / dir
            remote_script = argv[-1]
            marker = None
            for line in remote_script.splitlines():
                if "__BC_CWD_" in line:
                    start = line.index("__BC_CWD_")
                    marker = line[start : start + 23]
                    break
            if "cd sentinel-stack" in remote_script and marker:
                return MagicMock(returncode=0, stdout=f"\n{marker}/home/aaron/sentinel-stack\n", stderr="")
            if "\ndir\n" in remote_script and marker:
                self.assertIn("cd -- /home/aaron/sentinel-stack", remote_script)
                return MagicMock(returncode=0, stdout=f"README.md\ninstall.sh\n{marker}/home/aaron/sentinel-stack\n", stderr="")
            if "cd -" in remote_script and marker:
                self.assertIn("OLDPWD=/home/aaron", remote_script)
                return MagicMock(returncode=0, stdout=f"/home/aaron\n{marker}/home/aaron\n", stderr="")
            return MagicMock(returncode=0, stdout="", stderr="")

        with patch("bashcraft.tunnel_shell.subprocess.run", side_effect=_fake_ssh):
            self.assertTrue(shell.handle_line("cd sentinel-stack"))
            self.assertEqual(shell.remote_cwd, "/home/aaron/sentinel-stack")
            self.assertEqual(shell._short_cwd(), "~/sentinel-stack")
            # Silent successful cd must not spam "(exit 0, no output)"
            self.assertEqual(outputs, [])

            self.assertTrue(shell.handle_line("dir"))
            self.assertTrue(any("README.md" in o for o in outputs))

            outputs.clear()
            self.assertTrue(shell.handle_line("cd -"))
            self.assertEqual(shell.remote_cwd, "/home/aaron")
            self.assertEqual(shell._short_cwd(), "~")

        # `sudo ...` automatically allocates interactive PTY (-tt)
        with patch("bashcraft.tunnel_shell.subprocess.run", return_value=MagicMock(returncode=0)) as m_sudo:
            self.assertTrue(shell.handle_line("sudo dmesg -T | tail -n 10"))
            called_argv = m_sudo.call_args[0][0]
            self.assertIn("-tt", called_argv)
            self.assertIn("sudo dmesg -T | tail -n 10", called_argv[-1])
            self.assertIn("$HOME/.local/bin", called_argv[-1])

        # Interactive AI CLIs (`agy`, `opencode`, `gemini`) auto-allocate PTY (-tt)
        # while info flags (`agy --version`) stay fast non-TTY
        with patch("bashcraft.tunnel_shell.subprocess.run", return_value=MagicMock(returncode=0)) as m_agy:
            self.assertTrue(shell.handle_line("agy"))
            called_argv = m_agy.call_args[0][0]
            self.assertIn("-tt", called_argv)
            self.assertIn("$HOME/.local/bin", called_argv[-1])

        self.assertFalse(shell._needs_interactive_tty("agy --version"))
        self.assertTrue(shell._needs_interactive_tty("agy"))
        self.assertTrue(shell._needs_interactive_tty("opencode"))
        self.assertTrue(shell._needs_interactive_tty("python3"))
        self.assertFalse(shell._needs_interactive_tty("python3 -c 'print(1)'"))

        # Bare `reconnect` works in STANDBY mode
        shell.connected = False
        with patch.object(shell, "connect_tunnel", return_value=True) as m_rec:
            self.assertTrue(shell.handle_line("reconnect"))
            m_rec.assert_called_once()


if __name__ == "__main__":
    unittest.main()
