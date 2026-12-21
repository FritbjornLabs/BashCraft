"""
FritShield Unity integration plugin for BashCraft.

Enables IT-support CLI command bridging with strict Operator Approval Required gating.
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional, Tuple

from .carrier import CLICarrier, CarrierType
from .remote_admin import (
    DEFAULT_TTL_MINUTES,
    RemoteAdminError,
    RemoteAdminManager,
)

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
        remote_admin: Optional[RemoteAdminManager] = None,
    ):
        self.carrier = CLICarrier(preferred_carrier=preferred_carrier)
        self.skill_executor = skill_executor
        self.remote_admin = remote_admin or RemoteAdminManager()
        self._local_history: List[Dict[str, Any]] = []

    def attach_unity_executor(self, executor: Any) -> None:
        """Attach FritShield Unity's SkillExecutor instance."""
        self.skill_executor = executor
        self._register_skill_spec(executor)

    def _register_skill_spec(self, executor: Any) -> None:
        """Injects 'bashcraft_exec' and 'bashcraft_remote_terminal' SkillSpecs into Unity's catalog if not present."""
        if executor is None:
            return

        catalog = getattr(executor, "catalog", None)
        if catalog is None:
            return

        try:
            from fritshield_unity.skillset import SkillSpec

            if "bashcraft_exec" not in catalog:
                catalog["bashcraft_exec"] = SkillSpec(
                    id="bashcraft_exec",
                    title="BashCraft Carrier: Execute Managed Command",
                    category="IT Carrier",
                    description="Run an IT support CLI command through the active carrier (Antigravity `agy` primary / OpenCode fallback / Bash) with mandatory operator approval.",
                    role="host",
                    risk="privileged",
                    requires_root=True,
                    params_schema={
                        "cmd": "CLI shell command string to execute",
                        "requires_root": "Whether root privilege via pkexec is needed (default True)",
                        "source_node": "Originating node or mobile device ID",
                        "carrier": "Optional carrier harness override (antigravity, opencode, bash)",
                    },
                    examples=("run upgrade script", "bashcraft_exec"),
                )

            if "bashcraft_remote_terminal" not in catalog:
                catalog["bashcraft_remote_terminal"] = SkillSpec(
                    id="bashcraft_remote_terminal",
                    title="BashCraft: Remote Admin Terminal Intervention",
                    category="IT Carrier",
                    description=(
                        "Open an ephemeral, time-boxed, key-only LAN SSH admin terminal (with one-way Host -> Node "
                        "`:send` file transfer over the multiplexed tunnel) to a paired node when automated AI recovery fails. "
                        "Strictly human-operator approved."
                    ),
                    role="host",
                    risk="privileged",
                    requires_root=True,
                    params_schema={
                        "node_id": "Target paired node_id",
                        "host_target": "Optional LAN IP or .local mDNS hostname (auto-resolved from Hive snapshot if omitted)",
                        "ssh_user": "Remote SSH username (default: current host user)",
                        "ssh_port": "SSH port (default: 22)",
                        "ttl_minutes": "Ephemeral session lease duration in minutes (1-60, default 15)",
                        "remote_cmd": "Optional single audited recovery command instead of interactive terminal",
                        "reason": "Operational justification for remote admin intervention",
                    },
                    examples=("bashcraft remote aaron-HP-Laptop-14-fq0xxx", "open remote terminal to node"),
                )

            if "bashcraft_send_file" not in catalog:
                catalog["bashcraft_send_file"] = SkillSpec(
                    id="bashcraft_send_file",
                    title="BashCraft: Send File to Node (Host -> Node Only)",
                    category="IT Carrier",
                    description=(
                        "Transfer a local Host file, directory, or multi-GB backup archive to a paired node over "
                        "the existing BashCraft key-only LAN SSH connection with no wall-clock timeout "
                        "(strictly one-way Host -> Node; Node -> Host is forbidden)."
                    ),
                    role="host",
                    risk="privileged",
                    requires_root=True,
                    params_schema={
                        "node_id": "Target paired node_id",
                        "session_id": "Optional active BashCraft tunnel session_id to reuse",
                        "local_path": "Local Host file or directory path to upload",
                        "remote_dest": "Optional remote destination path on the target node (default: remote home)",
                        "recursive": "Recursively send directory contents (auto-enabled for directories)",
                        "resume": "Optional boolean: use resumable rsync (--partial) for large multi-GB backup archives",
                        "reason": "Operational justification for Host -> Node file transfer",
                    },
                    examples=("bashcraft send aaron-HP-Laptop-14-fq0xxx ~/Backups/archive.zip ~/backups/ --resume",),
                )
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

    # --- Integrated Remote Admin Intervention (Section 6) ---

    def request_remote_intervention(
        self,
        node_id: str,
        *,
        host_target: Optional[str] = None,
        ssh_user: Optional[str] = None,
        ssh_port: int = 22,
        ttl_minutes: int = DEFAULT_TTL_MINUTES,
        reason: str = "AI recovery failed — operator remote terminal intervention",
        requested_by: str = "operator",
        remote_cmd: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Stage an ephemeral, time-boxed remote admin terminal / recovery session
        to a paired node. Always requires explicit human operator approval.
        """
        lease = self.remote_admin.request_intervention(
            node_id,
            host_target=host_target,
            ssh_user=ssh_user,
            ssh_port=ssh_port,
            ttl_minutes=ttl_minutes,
            reason=reason,
            requested_by=requested_by,
            remote_cmd=remote_cmd,
        )

        params: Dict[str, Any] = {
            "session_id": lease.session_id,
            "node_id": lease.node_id,
            "host_target": lease.host_target,
            "ssh_user": lease.ssh_user,
            "ssh_port": lease.ssh_port,
            "ttl_minutes": lease.ttl_minutes,
            "reason": lease.reason,
        }
        if lease.remote_cmd:
            params["remote_cmd"] = lease.remote_cmd

        if self.skill_executor is not None:
            self._register_skill_spec(self.skill_executor)
            res = self.skill_executor.request_skill(
                "bashcraft_remote_terminal",
                params=params,
                requested_by=lease.requested_by,
                reason=lease.reason,
            )
            if isinstance(res, dict):
                res.setdefault("session", lease.to_dict())
            return res

        return {
            "ok": True,
            "status": "approval_required",
            "session": lease.to_dict(),
            "message": (
                f"Remote admin intervention ({lease.session_id}) to "
                f"{lease.ssh_user}@{lease.host_target} ({lease.node_id}, TTL={lease.ttl_minutes}m) "
                "queued for Operator Approval."
            ),
        }

    def approve_and_launch_remote_intervention(
        self,
        session_id: str,
        *,
        approved_by: str = "host_operator",
        identity_file: Optional[str] = None,
        dry_run: bool = False,
        raw_ssh: bool = False,
    ) -> Dict[str, Any]:
        """Approve a staged remote admin lease and launch the specialized pop-up tunnel CMD window or recovery command."""
        lease = self.remote_admin.approve_session(session_id, approved_by=approved_by)
        if lease.remote_cmd:
            return self.remote_admin.execute_remote_command(
                lease.session_id,
                lease.remote_cmd,
                identity_file=identity_file,
                dry_run=dry_run,
            )
        if raw_ssh:
            return self.remote_admin.launch_interactive_terminal(
                lease.session_id,
                identity_file=identity_file,
                dry_run=dry_run,
            )
        return self.remote_admin.launch_tunnel_console(
            lease.session_id,
            identity_file=identity_file,
            dry_run=dry_run,
        )

    def send_file_to_remote_node(
        self,
        session_id: str,
        local_path: str,
        remote_dest: Optional[str] = None,
        *,
        recursive: bool = False,
        preserve: bool = False,
        resume: bool = False,
        verify_checksum: Optional[bool] = None,
        timeout_sec: Optional[float] = None,
        identity_file: Optional[str] = None,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """Strictly one-way Host -> Node file upload reusing the active SSH tunnel session (no wall-clock timeout by default)."""
        return self.remote_admin.send_file_to_node(
            session_id,
            local_path,
            remote_dest,
            recursive=recursive,
            preserve=preserve,
            resume=resume,
            verify_checksum=verify_checksum,
            timeout_sec=timeout_sec,
            identity_file=identity_file,
            dry_run=dry_run,
        )

    def revoke_remote_intervention(
        self,
        session_id: str,
        *,
        revoked_by: str = "host_operator",
        reason: str = "Revoked by operator",
    ) -> Dict[str, Any]:
        lease = self.remote_admin.revoke_session(session_id, revoked_by=revoked_by, reason=reason)
        return {"ok": True, "session": lease.to_dict()}

    def list_remote_sessions(self, *, include_closed: bool = False) -> List[Dict[str, Any]]:
        return self.remote_admin.list_sessions(include_closed=include_closed)
