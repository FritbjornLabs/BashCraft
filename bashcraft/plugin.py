"""
FritShield Unity integration plugin for BashCraft.

Enables IT-support CLI command bridging with strict Operator Approval Required gating.
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional, Tuple

from .carrier import CLICarrier, CarrierType

DISALLOWED_SUBSTRINGS = (
    ";rm -rf /",
    "mkfs",
    "> /dev/sd",
    "dd if=",
    ":(){ :|:& };:",
)


class BashCraftSecurityError(ValueError):
    """Raised when an incoming command violates core security policies."""


class BashCraftPlugin:
    """
    Plugs BashCraft into FritShield Unity and Host Hive.
    Routes remote node & MobileMan CLI execution requests through
    the Host HUD's Operator Approval Required queue.
    """

    def __init__(
        self,
        skill_executor: Any = None,
        preferred_carrier: Optional[CarrierType] = None,
    ):
        self.carrier = CLICarrier(preferred_carrier=preferred_carrier)
        self.skill_executor = skill_executor
        self._local_history: List[Dict[str, Any]] = []

    def attach_unity_executor(self, executor: Any) -> None:
        """Attach FritShield Unity's SkillExecutor instance."""
        self.skill_executor = executor
        self._register_skill_spec(executor)

    def _register_skill_spec(self, executor: Any) -> None:
        """Injects the 'bashcraft_exec' SkillSpec into Unity's catalog if not present."""
        if executor is None:
            return

        catalog = getattr(executor, "catalog", None)
        if catalog is None or "bashcraft_exec" in catalog:
            return

        try:
            from fritshield_unity.skillset import SkillSpec

            spec = SkillSpec(
                id="bashcraft_exec",
                title="BashCraft Carrier: Execute Managed Command",
                category="IT Carrier",
                description="Run an IT support CLI command through the active carrier (OpenCode/Antigravity/Bash) with mandatory operator approval.",
                role="host",
                risk="privileged",
                requires_root=True,
                params_schema={
                    "cmd": "CLI shell command string to execute",
                    "requires_root": "Whether root privilege via pkexec is needed (default True)",
                    "source_node": "Originating node or mobile device ID",
                    "carrier": "Optional carrier harness override (opencode, antigravity, bash)",
                },
                examples=("run upgrade script", "bashcraft_exec"),
            )
            catalog["bashcraft_exec"] = spec
        except ImportError:
            pass

    def validate_command(self, cmd: str) -> None:
        """Enforces baseline sanity and prevents catastrophic destructive patterns."""
        clean = str(cmd or "").strip()
        if not clean:
            raise BashCraftSecurityError("Command string cannot be empty")
        if len(clean) > 2048:
            raise BashCraftSecurityError("Command string exceeds maximum limit (2048 chars)")
        low = clean.lower()
        for pattern in DISALLOWED_SUBSTRINGS:
            if pattern in low:
                raise BashCraftSecurityError(f"Command contains disallowed security breaker: {pattern!r}")

    def request_command_execution(
        self,
        cmd: str,
        *,
        source_node: str = "local",
        reason: str = "IT support task",
        requires_root: bool = True,
        carrier_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Main entry point for incoming node / MobileMan / Chat requests.
        Ensures all actions enter the Unity Operator Approval Required queue.
        """
        self.validate_command(cmd)

        clean_source = re.sub(r"[^A-Za-z0-9._-]", "", str(source_node or "local"))[:64] or "local"
        clean_reason = str(reason or "")[:200]

        params = {
            "cmd": cmd,
            "requires_root": bool(requires_root),
            "source_node": clean_source,
            "carrier": carrier_override or self.carrier.active_carrier.value,
        }

        # 1. Route through attached Unity SkillExecutor (generates PendingApproval in HUD)
        if self.skill_executor is not None:
            self._register_skill_spec(self.skill_executor)
            res = self.skill_executor.request_skill(
                "bashcraft_exec",
                params=params,
                requested_by=f"node:{clean_source}",
                reason=clean_reason,
            )
            return res

        # 2. Standalone simulation / queuing if running without live Unity HUD attached
        req_id = f"bc-{int(time.time())}-{clean_source}"
        entry = {
            "status": "approval_required",
            "approval_id": req_id,
            "command": cmd,
            "requires_root": requires_root,
            "source_node": clean_source,
            "reason": clean_reason,
            "carrier": self.carrier.active_carrier.value,
            "created_at": time.time(),
        }
        self._local_history.append(entry)
        return {
            "ok": True,
            "status": "approval_required",
            "approval": entry,
            "message": f"Command from '{clean_source}' queued for Operator Approval: {cmd}",
        }

    def execute_approved_command(
        self,
        cmd: str,
        requires_root: bool = True,
        timeout_sec: float = 60.0,
    ) -> Dict[str, Any]:
        """Executed only once operator approval has been granted."""
        self.validate_command(cmd)
        rc, out = self.carrier.execute_direct(cmd, requires_root=requires_root, timeout_sec=timeout_sec)
        return {
            "ok": rc == 0,
            "returncode": rc,
            "output": out,
            "carrier": self.carrier.active_carrier.value,
        }
