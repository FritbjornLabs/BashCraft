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


if __name__ == "__main__":
    unittest.main()
