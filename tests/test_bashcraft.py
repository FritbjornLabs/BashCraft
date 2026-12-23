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

    def test_one_way_host_to_node_transfer_validation_and_hardening(self):
        import os
        from bashcraft.remote_admin import (
            RemoteAdminError,
            validate_local_transfer_source,
            validate_no_reverse_transfer,
            validate_remote_transfer_dest,
        )

        # Valid local file and folder
        good_file = self.tmp_dir / "package.deb"
        good_file.write_bytes(b"deb-content-12345")
        good_dir = self.tmp_dir / "bundle"
        good_dir.mkdir()
        (good_dir / "notes.txt").write_text("hello node", encoding="utf-8")

        self.assertEqual(validate_local_transfer_source(good_file), good_file.resolve())
        self.assertEqual(validate_local_transfer_source(good_dir), good_dir.resolve())

        # Reject remote source specs, flag injection, missing files, maintainer scripts & private keys
        for bad_src in (
            "aaron@192.168.12.115:/etc/passwd",
            "192.168.12.115:secret.txt",
            "scp://aaron@192.168.12.115/tmp/x",
            "sftp://aaron@192.168.12.115/tmp/x",
            "-oProxyCommand=id",
            str(self.tmp_dir / "does_not_exist.txt"),
        ):
            with self.assertRaises(RemoteAdminError, msg=f"Should reject local source {bad_src!r}"):
                validate_local_transfer_source(bad_src)

        for forbidden_name in ("release.sh", "mirror_sftp.py", "sync-all-repos.py", "id_ed25519", "id_rsa"):
            fp = self.tmp_dir / forbidden_name
            fp.write_text("secret", encoding="utf-8")
            with self.assertRaises(RemoteAdminError, msg=f"Should block forbidden file {forbidden_name}"):
                validate_local_transfer_source(fp)

        # Symlink inside directory pointing to forbidden file is caught
        sneaky_dir = self.tmp_dir / "sneaky_dir"
        sneaky_dir.mkdir()
        os.symlink(self.tmp_dir / "id_ed25519", sneaky_dir / "innocent.txt")
        with self.assertRaises(RemoteAdminError):
            validate_local_transfer_source(sneaky_dir)

        # Remote destination normalization & guardrails
        self.assertEqual(
            validate_remote_transfer_dest(None, default_dir="/home/aaron/Downloads", remote_home="/home/aaron"),
            "/home/aaron/Downloads",
        )
        self.assertEqual(
            validate_remote_transfer_dest("~/incoming/pkg.deb", remote_home="/home/aaron"),
            "/home/aaron/incoming/pkg.deb",
        )
        self.assertEqual(
            validate_remote_transfer_dest("sub/", default_dir="/home/aaron/Downloads"),
            "/home/aaron/Downloads/sub/",
        )
        for bad_dest in (
            "-oProxyCommand=id",
            "other@192.168.1.9:/tmp/x",
            "scp://192.168.1.9/tmp/x",
            "/tmp/a;rm -rf /",
            "/dev/sda",
            "/proc/sys/kernel",
            "/etc/shadow",
            "/tmp/release.sh",
        ):
            with self.assertRaises(RemoteAdminError, msg=f"Should reject remote dest {bad_dest!r}"):
                validate_remote_transfer_dest(bad_dest)

        # One-way :local command validator blocks Node -> Host pulls while permitting safe Host commands
        for bad_local in (
            "sftp aaron@192.168.12.115",
            "scp aaron@192.168.12.115:/etc/hosts .",
            "scp -P 22 $BASHCRAFT_TUNNEL_TARGET:/home/aaron/secret.txt ./loot.txt",
            "rsync -av aaron@192.168.12.115:/home/aaron/docs/ ./loot/",
            "scp -3 a@192.168.1.2:/x b@192.168.1.3:/y",
            "ssh -R 9000:127.0.0.1:22 aaron@192.168.12.115",
            "ssh aaron@192.168.12.115 'cat /etc/passwd' > loot.txt",
            "ssh aaron@192.168.12.115 'tar cz /etc' | tar xz",
            "curl http://192.168.12.115:8000/secret -o loot",
        ):
            with self.assertRaises(RemoteAdminError, msg=f"Should block reverse local command {bad_local!r}"):
                validate_no_reverse_transfer(bad_local, host_target="192.168.12.115")

        for ok_local in (
            "ls -la",
            "ssh-add -l",
            "ssh-copy-id aaron@192.168.12.115",
            "curl -fsS http://127.0.0.1:8797/api/v1/health",
            "scp ./package.deb aaron@192.168.12.115:/tmp/",
        ):
            self.assertEqual(validate_no_reverse_transfer(ok_local, host_target="192.168.12.115"), ok_local)

    def test_send_file_reuses_existing_ssh_control_master_and_audits(self):
        from unittest.mock import MagicMock, patch
        from bashcraft.remote_admin import RemoteAdminError

        mgr = self._make_mgr()
        lease = mgr.request_intervention(
            "aaron-HP-Laptop-14-fq0xxx",
            host_target="192.168.12.115",
            ssh_user="aaron",
            ttl_minutes=15,
            reason="One-way transfer test",
            now=3000.0,
        )

        payload_file = self.tmp_dir / "installer.deb"
        payload_file.write_bytes(b"fritshield-node-deb-payload")

        # Cannot transfer before operator approval
        with self.assertRaises(RemoteAdminError):
            mgr.send_file_to_node(lease.session_id, payload_file, "/tmp/", dry_run=True, now=3001.0)

        mgr.approve_session(lease.session_id, approved_by="host_operator", now=3005.0)

        # Hardened SSH & SCP argv include transport lockdowns and ControlMaster socket reuse
        ssh_argv = mgr.build_ssh_argv(lease, interactive=True)
        for opt in ("ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes", "Tunnel=no", "PermitLocalCommand=no"):
            self.assertIn(opt, ssh_argv)

        fake_sock = self.tmp_dir / f"bc-{lease.session_id}.sock"
        fake_sock.write_text("mock-socket", encoding="utf-8")

        dry = mgr.send_file_to_node(
            lease.session_id,
            payload_file,
            "/tmp/installer.deb",
            control_sock=fake_sock,
            dry_run=True,
            now=3010.0,
        )
        self.assertTrue(dry["ok"])
        self.assertEqual(dry["direction"], "host_to_node")
        self.assertIn("-B", dry["argv"])
        self.assertIn("ForwardAgent=no", dry["argv"])
        self.assertIn("ClearAllForwardings=yes", dry["argv"])
        self.assertIn(f"ControlPath={fake_sock}", dry["argv"])
        self.assertEqual(dry["argv"][-2], str(payload_file.resolve()))
        self.assertEqual(dry["argv"][-1], "aaron@192.168.12.115:/tmp/installer.deb")
        self.assertEqual(len(dry["sha256"]), 64)

        # Real mocked send verifies live ControlMaster check & reuse + audit chain + legacy -O fallback
        calls = []

        def _mock_run(argv, **kwargs):
            calls.append(argv)
            if "-O" in argv and "check" in argv:
                return MagicMock(returncode=0, stdout="", stderr="")
            if argv[0].endswith("scp") and "-O" not in argv:
                return MagicMock(returncode=1, stdout="", stderr="subsystem request failed on channel 0")
            return MagicMock(returncode=0, stdout="", stderr="")

        with patch("bashcraft.remote_admin.subprocess.run", side_effect=_mock_run):
            res = mgr.send_file_to_node(
                lease.session_id,
                payload_file,
                "/home/aaron/My Docs/installer.deb",
                control_sock=fake_sock,
                now=3012.0,
            )
        self.assertTrue(res["ok"])
        self.assertTrue(res["reused_control_master"])
        self.assertEqual(res["protocol"], "scp_legacy_over_ssh_mux")
        self.assertEqual(len(calls), 3)  # ssh -O check, scp SFTP attempt, scp -O fallback
        self.assertIn("-O", calls[2])
        self.assertIn("aaron@192.168.12.115:'/home/aaron/My Docs/installer.deb'", calls[2][-1])

        # Verify lease tracks transfers and SHA-256 audit chain remains intact
        updated = mgr.get_session(lease.session_id, now=3015.0)
        self.assertEqual(len(updated.transfers), 1)
        self.assertEqual(updated.transfers[0]["direction"], "host_to_node")
        ok_chain, count, _ = mgr.verify_audit_chain()
        self.assertTrue(ok_chain)
        self.assertGreaterEqual(count, 4)

    def test_tunnel_shell_send_command_and_blocks_reverse_transfers(self):
        from unittest.mock import MagicMock, patch
        from bashcraft.tunnel_shell import BashCraftTunnelShell

        mgr = self._make_mgr()
        lease = mgr.request_intervention(
            "aaron-HP-Laptop-14-fq0xxx",
            host_target="192.168.12.115",
            ssh_user="aaron",
            ttl_minutes=15,
            reason="Tunnel one-way transfer shell test",
        )
        mgr.approve_session(lease.session_id, approved_by="host_operator")

        outputs = []
        shell = BashCraftTunnelShell(mgr, lease.session_id, output_fn=outputs.append)
        shell.local_cwd = self.tmp_dir
        shell.remote_home = "/home/aaron"
        shell.remote_cwd = "/home/aaron/Downloads"

        sample = self.tmp_dir / "patch.sh"
        sample.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")

        # Node -> Host directives are strictly blocked & audited
        for reverse_cmd in (
            ":get /etc/passwd",
            ":pull ~/secret.txt .",
            ":download /var/log/syslog",
            ":fetch notes.txt",
            ":recv file.bin",
            ":local sftp aaron@192.168.12.115",
            ":local scp aaron@192.168.12.115:/etc/hosts .",
        ):
            outputs.clear()
            self.assertTrue(shell.handle_line(reverse_cmd))
            self.assertTrue(any("BLOCKED" in o for o in outputs), f"Expected BLOCKED for {reverse_cmd}")

        # `:send patch.sh` reuses tunnel ControlMaster socket & defaults remote_dest to remote_cwd
        with patch("bashcraft.remote_admin.subprocess.run", return_value=MagicMock(returncode=0, stdout="", stderr="")) as m_scp:
            outputs.clear()
            self.assertTrue(shell.handle_line(":send patch.sh"))
            called_argv = m_scp.call_args[0][0]
            self.assertTrue(called_argv[0].endswith("scp"))
            self.assertIn(f"ControlPath={shell.control_sock}", called_argv)
            self.assertEqual(called_argv[-2], str(sample.resolve()))
            self.assertEqual(called_argv[-1], "aaron@192.168.12.115:/home/aaron/Downloads")
            self.assertTrue(any("SENT Host -> Node" in o for o in outputs))

        # `:history` and `:status` reflect the transfer
        outputs.clear()
        self.assertTrue(shell.handle_line(":history"))
        self.assertTrue(any("patch.sh" in o for o in outputs))
        outputs.clear()
        self.assertTrue(shell.handle_line(":status"))
        self.assertTrue(any("Transfers Sent: 1" in o for o in outputs))

        # CLI `bashcraft send --dry-run` works and `bashcraft get` / `pull` are blocked
        from bashcraft.cli import main

        rc_blocked = main(["get", "aaron@192.168.12.115:/etc/passwd"])
        self.assertEqual(rc_blocked, 2)
        rc_pull = main(["pull", "/tmp/x"])
        self.assertEqual(rc_pull, 2)
        rc_send = main(
            [
                "send",
                str(sample),
                "/tmp/patch.sh",
                "--session",
                lease.session_id,
                "--state-file",
                str(self.state),
                "--audit-ledger",
                str(self.ledger),
                "--dry-run",
            ]
        )
        self.assertEqual(rc_send, 0)

    def test_large_backup_transfer_no_wall_clock_timeout_single_pass_and_resumable_rsync(self):
        from unittest.mock import MagicMock, patch
        from bashcraft.cli import main
        from bashcraft.remote_admin import _measure_local_sources
        from bashcraft.tunnel_shell import BashCraftTunnelShell

        mgr = self._make_mgr()
        lease = mgr.request_intervention(
            "aaron-HP-Laptop-14-fq0xxx",
            host_target="192.168.12.115",
            ssh_user="aaron",
            ttl_minutes=15,
            reason="Multi-GB backup container transfer test",
        )
        mgr.approve_session(lease.session_id, approved_by="host_operator")

        archive = self.tmp_dir / "drive_backup.zip"
        archive.write_bytes(b"PK\x03\x04mock-large-backup-archive-bytes")

        # 1. Single-pass disk read for large files above threshold skips upfront SHA-256 read
        fcount, tbytes, sha_skip, skipped_flag = _measure_local_sources(
            [archive], compute_sha256=None, max_inline_sha256_bytes=10
        )
        self.assertEqual(fcount, 1)
        self.assertEqual(tbytes, archive.stat().st_size)
        self.assertIsNone(sha_skip)
        self.assertTrue(skipped_flag)

        # Explicit compute_sha256=True forces SHA-256 even above threshold
        _, _, sha_forced, skipped_forced = _measure_local_sources(
            [archive], compute_sha256=True, max_inline_sha256_bytes=10
        )
        self.assertEqual(len(sha_forced), 64)
        self.assertFalse(skipped_forced)

        # 2. Default transfer passes timeout=None (unlimited wall-clock for multi-GB transfers)
        captured_timeouts = []

        def _mock_unlimited_run(argv, **kwargs):
            captured_timeouts.append((argv[0], kwargs.get("timeout", "MISSING")))
            return MagicMock(returncode=0, stdout="", stderr="")

        with patch("bashcraft.remote_admin.subprocess.run", side_effect=_mock_unlimited_run):
            res = mgr.send_file_to_node(lease.session_id, archive, "/home/aaron/backups/")
        self.assertTrue(res["ok"])
        self.assertIsNone(res["timeout_sec"])
        scp_timeouts = [t for prog, t in captured_timeouts if prog.endswith("scp")]
        self.assertEqual(scp_timeouts, [None])

        # 3. Resumable `--resume` mode builds hardened one-way rsync (--partial -s -t) reusing ControlMaster
        fake_sock = self.tmp_dir / f"bc-{lease.session_id}.sock"
        fake_sock.write_text("mock-socket", encoding="utf-8")
        with patch("bashcraft.remote_admin.shutil.which", side_effect=lambda b: f"/usr/bin/{b}"):
            dry_rsync = mgr.send_file_to_node(
                lease.session_id,
                archive,
                "/home/aaron/My Backups/drive_backup.zip",
                resume=True,
                control_sock=fake_sock,
                dry_run=True,
            )
        self.assertTrue(dry_rsync["ok"])
        self.assertTrue(dry_rsync["resumable"])
        self.assertIsNone(dry_rsync["timeout_sec"])
        self.assertEqual(dry_rsync["argv"][0], "/usr/bin/rsync")
        self.assertIn("--partial", dry_rsync["argv"])
        self.assertIn("-s", dry_rsync["argv"])
        rsh_idx = dry_rsync["argv"].index("-e") + 1
        self.assertIn("ForwardAgent=no", dry_rsync["argv"][rsh_idx])
        self.assertIn(f"ControlPath={fake_sock}", dry_rsync["argv"][rsh_idx])
        self.assertEqual(dry_rsync["argv"][-1], "aaron@192.168.12.115:/home/aaron/My Backups/drive_backup.zip")

        # 4. If remote node lacks rsync (rc=127), automatically falls back to scp over same tunnel
        fallback_progs = []

        def _mock_rsync_missing_on_node(argv, **kwargs):
            fallback_progs.append(Path(argv[0]).name)
            if argv[0].endswith("rsync"):
                return MagicMock(returncode=127, stdout="", stderr="bash: rsync: command not found")
            return MagicMock(returncode=0, stdout="", stderr="")

        with (
            patch("bashcraft.remote_admin.shutil.which", side_effect=lambda b: f"/usr/bin/{b}"),
            patch("bashcraft.remote_admin.subprocess.run", side_effect=_mock_rsync_missing_on_node),
        ):
            res_fb = mgr.send_file_to_node(
                lease.session_id,
                archive,
                "/home/aaron/backups/",
                resume=True,
            )
        self.assertTrue(res_fb["ok"])
        self.assertFalse(res_fb["resumable"])
        self.assertIn("rsync", fallback_progs)
        self.assertIn("scp", fallback_progs)

        # 5. Tunnel `:send --resume` and CLI `bashcraft send --resume` work end-to-end
        outputs = []
        shell = BashCraftTunnelShell(mgr, lease.session_id, output_fn=outputs.append)
        shell.local_cwd = self.tmp_dir
        shell.remote_home = "/home/aaron"
        shell.remote_cwd = "/home/aaron/backups"
        with (
            patch("bashcraft.remote_admin.shutil.which", side_effect=lambda b: f"/usr/bin/{b}"),
            patch("bashcraft.remote_admin.subprocess.run", return_value=MagicMock(returncode=0, stdout="", stderr="")) as m_sh,
        ):
            self.assertTrue(shell.handle_line(":send --resume drive_backup.zip"))
            self.assertTrue(m_sh.call_args[0][0][0].endswith("rsync"))
            self.assertIsNone(m_sh.call_args[1].get("timeout"))
            self.assertTrue(any("SENT Host -> Node" in o for o in outputs))

        rc_cli = main(
            [
                "send",
                "--resume",
                str(archive),
                "/home/aaron/backups/",
                "--session",
                lease.session_id,
                "--state-file",
                str(self.state),
                "--audit-ledger",
                str(self.ledger),
                "--dry-run",
            ]
        )
        self.assertEqual(rc_cli, 0)

    def test_ssh_user_inference_ignores_failed_sessions_and_probes_generic_nodes(self):
        import json
        from unittest.mock import MagicMock, patch
        from bashcraft.remote_admin import infer_default_ssh_user
        from bashcraft.tunnel_shell import BashCraftTunnelShell

        # 1. Poisoned rc=255 session as 'someone' must NOT override earlier verified rc=0 'aaron' session
        self.state.write_text(
            json.dumps(
                {
                    "rem-good": {
                        "session_id": "rem-good",
                        "node_id": "aaron-HP-Laptop-14-fq0xxx",
                        "host_target": "192.168.12.115",
                        "ssh_user": "aaron",
                        "ssh_port": 22,
                        "reason": "ok",
                        "requested_by": "operator",
                        "ttl_minutes": 15,
                        "status": "closed",
                        "created_at": 1000.0,
                        "commands_run": [{"command": "uptime", "returncode": 0}],
                    },
                    "rem-poisoned": {
                        "session_id": "rem-poisoned",
                        "node_id": "aaron-HP-Laptop-14-fq0xxx",
                        "host_target": "192.168.12.115",
                        "ssh_user": "someone",
                        "ssh_port": 22,
                        "reason": "failed",
                        "requested_by": "operator",
                        "ttl_minutes": 15,
                        "status": "closed",
                        "created_at": 2000.0,
                        "commands_run": [{"command": "uptime", "returncode": 255}],
                    },
                }
            ),
            encoding="utf-8",
        )
        inferred = infer_default_ssh_user(
            "aaron-HP-Laptop-14-fq0xxx",
            state_file_path=self.state,
            hive_snapshot_path=self.snapshot,
        )
        self.assertEqual(inferred, "aaron")

        # 2. Generic node name ('fritshield-node-test') uses BatchMode LAN probe to discover 'ubuntu'
        def _fake_probe_run(argv, **kwargs):
            target_arg = argv[-2]
            if target_arg == "ubuntu@192.168.12.191":
                return MagicMock(returncode=0, stdout="", stderr="")
            return MagicMock(returncode=255, stdout="", stderr="Permission denied (publickey,password).")

        with patch("bashcraft.remote_admin.subprocess.run", side_effect=_fake_probe_run):
            probed_user = infer_default_ssh_user(
                "fritshield-node-test",
                state_file_path=self.state,
                hive_snapshot_path=self.snapshot,
                host_target="192.168.12.191",
                probe_lan=True,
            )
        self.assertEqual(probed_user, "ubuntu")

        # 3. TunnelShell auto-recovers if opened with wrong user ('someone') and switches to 'ubuntu'
        mgr = self._make_mgr()
        lease = mgr.request_intervention(
            "fritshield-node-test",
            host_target="192.168.12.191",
            ssh_user="someone",
            ttl_minutes=15,
            reason="auto-recover test",
        )
        mgr.approve_session(lease.session_id, approved_by="host_operator")
        outputs = []
        shell = BashCraftTunnelShell(mgr, lease.session_id, output_fn=outputs.append)

        def _fake_connect_and_probe(argv, **kwargs):
            user_host = next((a for a in argv if "@192.168.12.191" in a), "")
            if user_host.startswith("ubuntu@"):
                return MagicMock(returncode=0, stdout="fritshield-node-test\nLinux 6.8\n/home/ubuntu\n", stderr="")
            return MagicMock(
                returncode=255,
                stdout="",
                stderr="someone@192.168.12.191: Permission denied (publickey,password).",
            )

        with (
            patch("bashcraft.tunnel_shell.subprocess.run", side_effect=_fake_connect_and_probe),
            patch("bashcraft.remote_admin.subprocess.run", side_effect=_fake_connect_and_probe),
        ):
            ok = shell.connect_tunnel()
        self.assertTrue(ok)
        self.assertEqual(mgr.get_session(lease.session_id).ssh_user, "ubuntu")


if __name__ == "__main__":
    unittest.main()
