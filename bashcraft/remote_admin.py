"""
Integrated Remote Admin Intervention for BashCraft.

Provides ephemeral, time-boxed, key-only LAN SSH terminal and recovery command
intervention when AI/automated recovery fails on a paired FritShield node.

Security model:
- Strictly human-operator initiated / approved (never AI-autonomous).
- LAN / loopback / mDNS (.local) targets only — prevents arbitrary public-host
  pivoting and SSH option injection (leading '-' rejected, '--' enforced).
- Key-only SSH authentication (PasswordAuthentication=no,
  KbdInteractiveAuthentication=no, PubkeyAuthentication=yes).
- Zero-shell execution (shell=False) for all subprocess invocations.
- Pull-only boundary & destructive-pattern guardrails enforced on one-shot
  remote recovery commands.
- Tamper-evident SHA-256 hash-chained JSONL audit log for every lease event.
"""

from __future__ import annotations

import getpass
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

NODE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SSH_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
LAN_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

DEFAULT_TTL_MINUTES = 15
MIN_TTL_MINUTES = 1
MAX_TTL_MINUTES = 60
DEFAULT_HIVE_SNAPSHOT = Path("/run/sentinel-healer/hive_snapshot.json")
DEFAULT_AUDIT_LEDGER = Path.home() / ".local" / "share" / "bashcraft" / "remote_admin_ledger.jsonl"
DEFAULT_STATE_FILE = Path.home() / ".local" / "share" / "bashcraft" / "remote_admin_sessions.json"

PULL_ONLY_FORBIDDEN_TOKENS = (
    "release.sh",
    "sync-status.sh",
    "mirror_sftp.py",
    "sync-all-repos.py",
    "git push",
)

DISALLOWED_REMOTE_PATTERNS = (
    ";rm -rf /",
    "rm -rf /",
    "mkfs",
    "> /dev/sd",
    "dd if=",
    ":(){ :|:& };:",
)

TERMINAL_EMULATORS: Tuple[Tuple[str, List[str]], ...] = (
    ("ptyxis", ["-s", "-T", "{title}", "--"]),
    ("gnome-terminal", ["--title", "{title}", "--"]),
    ("xfce4-terminal", ["--title={title}", "-x"]),
    ("konsole", ["-p", "tabtitle={title}", "-e"]),
    ("alacritty", ["--title", "{title}", "-e"]),
    ("kitty", ["--title", "{title}"]),
    ("xterm", ["-T", "{title}", "-e"]),
    ("x-terminal-emulator", ["-T", "{title}", "-e"]),
)


class RemoteAdminError(ValueError):
    """Raised when a remote admin intervention request violates security policy."""


@dataclass
class RemoteSessionLease:
    session_id: str
    node_id: str
    host_target: str
    ssh_user: str
    ssh_port: int
    reason: str
    requested_by: str
    ttl_minutes: int
    status: str = "pending_approval"  # pending_approval | active | closed | revoked | expired | denied
    ai_recommended: bool = False
    approved_by: Optional[str] = None
    created_at: float = field(default_factory=time.time)
    approved_at: Optional[float] = None
    expires_at: Optional[float] = None
    closed_at: Optional[float] = None
    remote_cmd: Optional[str] = None
    pid: Optional[int] = None
    commands_run: List[Dict[str, Any]] = field(default_factory=list)

    def is_expired(self, *, now: Optional[float] = None) -> bool:
        if self.expires_at is None:
            return False
        cur = float(now) if now is not None else time.time()
        return cur >= self.expires_at

    def remaining_seconds(self, *, now: Optional[float] = None) -> int:
        if self.status != "active" or self.expires_at is None:
            return 0
        cur = float(now) if now is not None else time.time()
        return max(0, int(round(self.expires_at - cur)))

    def to_dict(self, *, now: Optional[float] = None) -> Dict[str, Any]:
        d = asdict(self)
        d["remaining_seconds"] = self.remaining_seconds(now=now)
        return d


def validate_node_id(node_id: str) -> str:
    clean = str(node_id or "").strip()
    if not clean or not NODE_ID_RE.match(clean):
        raise RemoteAdminError(f"Invalid node_id: {node_id!r}")
    return clean


def validate_ssh_user(ssh_user: Optional[str] = None) -> str:
    raw = str(ssh_user or "").strip() or getpass.getuser()
    if not SSH_USER_RE.match(raw):
        raise RemoteAdminError(f"Invalid SSH username: {raw!r}")
    return raw


def validate_ssh_port(port: int = 22) -> int:
    try:
        p = int(port)
    except (TypeError, ValueError) as exc:
        raise RemoteAdminError(f"Invalid SSH port: {port!r}") from exc
    if p < 1 or p > 65535:
        raise RemoteAdminError(f"SSH port out of range (1-65535): {p}")
    return p


def validate_lan_target(host_target: str) -> str:
    """
    Validate that the SSH host target is strictly a LAN / loopback / link-local
    IP address or a safe single-label / .local mDNS hostname.
    Prevents SSH flag injection (leading '-') and arbitrary public-Internet pivots.
    """
    clean = str(host_target or "").strip()
    if not clean:
        raise RemoteAdminError("SSH host target cannot be empty")
    if clean.startswith("-") or any(ch in clean for ch in (" ", "\t", "\n", "\r", "@", "/", "\\", ":", ";")):
        # Allow IPv6 literals only if parsed by ipaddress below
        if ":" in clean and not clean.startswith("-") and not any(ch in clean for ch in (" ", "\t", "\n", "\r", "@", "/", "\\", ";")):
            pass
        else:
            raise RemoteAdminError(f"Unsafe characters in SSH host target: {host_target!r}")

    # 1. Try IP address literal
    try:
        ip = ipaddress.ip_address(clean)
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return str(ip)
        raise RemoteAdminError(
            f"Refusing non-LAN IP target {clean!r}: remote admin intervention is restricted to LAN/private addresses."
        )
    except ValueError:
        pass

    # 2. Safe local / mDNS (.local) hostname
    lower = clean.lower()
    if lower.endswith(".local"):
        label = lower[:-6]
        if LAN_HOST_LABEL_RE.match(label):
            return clean
        raise RemoteAdminError(f"Invalid mDNS hostname: {host_target!r}")

    if LAN_HOST_LABEL_RE.match(clean):
        return clean

    raise RemoteAdminError(
        f"Host target {host_target!r} is not a private LAN IP or .local/LAN hostname."
    )


def validate_remote_command(cmd: str) -> str:
    clean = str(cmd or "").strip()
    if not clean:
        raise RemoteAdminError("Remote command cannot be empty")
    if len(clean) > 2048:
        raise RemoteAdminError("Remote command exceeds maximum length (2048 chars)")
    low = clean.lower()
    for bad in PULL_ONLY_FORBIDDEN_TOKENS:
        if bad in low:
            raise RemoteAdminError(f"Blocked by Pull-Only Security Boundary: {bad!r} is forbidden.")
    for pattern in DISALLOWED_REMOTE_PATTERNS:
        if pattern in low:
            raise RemoteAdminError(f"Remote command contains disallowed pattern: {pattern!r}")
    return clean


def resolve_node_target(
    node_id: str,
    *,
    hive_snapshot_path: Path = DEFAULT_HIVE_SNAPSHOT,
) -> Tuple[str, str]:
    """
    Resolve a paired node_id to a LAN SSH target (`host_target`, `resolution_source`).
    Checks live `hive_snapshot.json` for `peer_ip` first, then falls back to `<hostname>.local`.
    """
    clean_nid = validate_node_id(node_id)
    if hive_snapshot_path.is_file():
        try:
            snap = json.loads(hive_snapshot_path.read_text(encoding="utf-8"))
            for section in ("connected_nodes", "registered_nodes"):
                for item in snap.get(section) or []:
                    if not isinstance(item, dict):
                        continue
                    if str(item.get("node_id") or "") == clean_nid:
                        peer_ip = str(item.get("peer_ip") or "").strip()
                        if peer_ip:
                            return validate_lan_target(peer_ip), "hive_snapshot_peer_ip"
                        hostname = str(item.get("hostname") or clean_nid).strip()
                        if hostname:
                            mdns = hostname if hostname.endswith(".local") else f"{hostname}.local"
                            return validate_lan_target(mdns), "hive_snapshot_mdns"
        except (OSError, json.JSONDecodeError, RemoteAdminError):
            pass

    mdns_fallback = clean_nid if clean_nid.endswith(".local") else f"{clean_nid}.local"
    return validate_lan_target(mdns_fallback), "mdns_fallback"


def detect_terminal_emulator() -> Optional[Tuple[str, List[str]]]:
    """Find an available local desktop terminal emulator for interactive pop-up windows."""
    for binary, flags in TERMINAL_EMULATORS:
        path = shutil.which(binary)
        if not path:
            continue
        if binary == "x-terminal-emulator":
            resolved_name = os.path.basename(os.path.realpath(path)).lower()
            if resolved_name == "ptyxis":
                return path, ["-s", "-T", "{title}", "--"]
            if resolved_name == "gnome-terminal":
                return path, ["--title", "{title}", "--"]
        return path, list(flags)
    return None


def infer_default_ssh_user(node_id: str, *, state_file_path: Path = DEFAULT_STATE_FILE) -> str:
    """
    Pick a smart default SSH username for a paired node:
    1. Most recent ssh_user used for this node_id in BashCraft's session state, if valid.
    2. Lowercase user prefix if node_id matches `<user>-HP-...` / `<user>-laptop...` only when matching
       a safe POSIX username pattern AND explicitly requested by callers; otherwise current Host user.
    """
    try:
        if state_file_path.is_file():
            raw = json.loads(state_file_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                matching = [
                    item for item in raw.values()
                    if isinstance(item, dict) and str(item.get("node_id") or "") == node_id and item.get("ssh_user")
                ]
                matching.sort(key=lambda x: float(x.get("created_at") or 0.0), reverse=True)
                for item in matching:
                    cand = str(item.get("ssh_user") or "").strip()
                    if SSH_USER_RE.match(cand):
                        return cand
    except Exception:
        pass
    return validate_ssh_user(None)


class RemoteAdminManager:
    """
    Manages time-boxed, operator-approved, audited LAN SSH admin intervention
    sessions when automated AI recovery fails on a paired FritShield node.
    """

    def __init__(
        self,
        *,
        audit_ledger_path: Optional[Path] = None,
        state_file_path: Optional[Path] = None,
        hive_snapshot_path: Optional[Path] = None,
        audit_callback: Optional[Callable[[str, Dict[str, Any]], None]] = None,
        persist_state: bool = True,
    ) -> None:
        self._lock = threading.RLock()
        self.audit_ledger_path = Path(audit_ledger_path) if audit_ledger_path is not None else DEFAULT_AUDIT_LEDGER
        self.state_file_path = Path(state_file_path) if state_file_path is not None else DEFAULT_STATE_FILE
        self.hive_snapshot_path = Path(hive_snapshot_path) if hive_snapshot_path is not None else DEFAULT_HIVE_SNAPSHOT
        self._audit_callback = audit_callback
        self._persist_state = bool(persist_state)
        self._sessions: Dict[str, RemoteSessionLease] = {}
        self._procs: Dict[str, subprocess.Popen[Any]] = {}
        self._last_hash: str = self._load_last_ledger_hash()
        if self._persist_state:
            self._load_sessions()

    def _load_last_ledger_hash(self) -> str:
        if not self.audit_ledger_path.is_file():
            return "GENESIS"
        try:
            lines = [ln.strip() for ln in self.audit_ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if not lines:
                return "GENESIS"
            last = json.loads(lines[-1])
            return str(last.get("entry_hash") or "GENESIS")
        except Exception:
            return "GENESIS"

    def _append_audit(self, event_type: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            record = {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "epoch": round(time.time(), 3),
                "event_type": event_type,
                "payload": payload,
                "prev_hash": self._last_hash,
            }
            canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            entry_hash = hashlib.sha256(canonical).hexdigest()
            record["entry_hash"] = entry_hash
            self._last_hash = entry_hash

            try:
                self.audit_ledger_path.parent.mkdir(parents=True, exist_ok=True)
                with self.audit_ledger_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, sort_keys=True) + "\n")
                try:
                    os.chmod(self.audit_ledger_path, 0o600)
                except OSError:
                    pass
            except OSError:
                pass

            if self._audit_callback is not None:
                try:
                    self._audit_callback(event_type, payload)
                except Exception:
                    pass
            return record

    def verify_audit_chain(self) -> Tuple[bool, int, str]:
        """Verify SHA-256 hash chain integrity of the remote admin audit ledger."""
        if not self.audit_ledger_path.is_file():
            return True, 0, "No audit entries recorded yet."
        prev = "GENESIS"
        count = 0
        try:
            for idx, raw in enumerate(self.audit_ledger_path.read_text(encoding="utf-8").splitlines(), 1):
                line = raw.strip()
                if not line:
                    continue
                obj = json.loads(line)
                stored_hash = obj.pop("entry_hash", None)
                if obj.get("prev_hash") != prev:
                    return False, count, f"Chain break at entry {idx}: expected prev_hash={prev}"
                canonical = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
                expected = hashlib.sha256(canonical).hexdigest()
                if stored_hash != expected:
                    return False, count, f"Hash mismatch at entry {idx}"
                prev = stored_hash
                count += 1
        except Exception as exc:
            return False, count, f"Ledger verification error: {exc}"
        return True, count, f"Verified {count} chained remote admin audit entry(ies)."

    def _save_sessions(self) -> None:
        if not self._persist_state:
            return
        try:
            self.state_file_path.parent.mkdir(parents=True, exist_ok=True)
            data = {sid: lease.to_dict() for sid, lease in self._sessions.items()}
            # Strip derived field before storing
            for item in data.values():
                item.pop("remaining_seconds", None)
            tmp = self.state_file_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
            os.replace(tmp, self.state_file_path)
            try:
                os.chmod(self.state_file_path, 0o600)
            except OSError:
                pass
        except OSError:
            pass

    def _load_sessions(self) -> None:
        if not self.state_file_path.is_file():
            return
        try:
            raw = json.loads(self.state_file_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return
            for sid, item in raw.items():
                if not isinstance(item, dict):
                    continue
                item.pop("remaining_seconds", None)
                self._sessions[sid] = RemoteSessionLease(**item)
        except Exception:
            pass

    def _expire_stale_locked(self, *, now: Optional[float] = None) -> None:
        cur = float(now) if now is not None else time.time()
        changed = False
        for lease in self._sessions.values():
            if lease.status == "active" and lease.is_expired(now=cur):
                lease.status = "expired"
                lease.closed_at = cur
                self._terminate_proc_locked(lease.session_id)
                self._append_audit(
                    "session_expired",
                    {"session_id": lease.session_id, "node_id": lease.node_id, "host_target": lease.host_target},
                )
                changed = True
        if changed:
            self._save_sessions()

    def _terminate_proc_locked(self, session_id: str) -> None:
        proc = self._procs.pop(session_id, None)
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
            return
        # Cross-process revocation (e.g. HUD revoking a pop-up window spawned in another process):
        # Verify /proc/<pid>/cmdline still matches this exact session_id to prevent PID-reuse hazards.
        lease = self._sessions.get(session_id)
        pid = lease.pid if lease is not None else None
        if pid and isinstance(pid, int) and pid > 1:
            cmdline_path = Path(f"/proc/{pid}/cmdline")
            try:
                if cmdline_path.is_file():
                    raw_cmd = cmdline_path.read_bytes().decode("utf-8", errors="ignore")
                    if session_id in raw_cmd:
                        os.kill(pid, 15)  # SIGTERM
            except OSError:
                pass

    def request_intervention(
        self,
        node_id: str,
        *,
        host_target: Optional[str] = None,
        ssh_user: Optional[str] = None,
        ssh_port: int = 22,
        ttl_minutes: int = DEFAULT_TTL_MINUTES,
        reason: str = "AI recovery failed — human operator terminal intervention",
        requested_by: str = "operator",
        remote_cmd: Optional[str] = None,
        now: Optional[float] = None,
    ) -> RemoteSessionLease:
        """
        Stage a remote admin intervention request.
        Always starts in `pending_approval` status — never executes autonomously.
        """
        clean_nid = validate_node_id(node_id)
        clean_user = validate_ssh_user(ssh_user)
        clean_port = validate_ssh_port(ssh_port)
        clean_ttl = max(MIN_TTL_MINUTES, min(MAX_TTL_MINUTES, int(ttl_minutes)))
        clean_reason = str(reason or "Operator intervention").strip()[:240]
        clean_requester = re.sub(r"[^A-Za-z0-9:._-]", "", str(requested_by or "operator"))[:64] or "operator"
        ai_recommended = clean_requester.lower().startswith(("ai:", "agent:", "ollama:", "node:"))

        if host_target:
            resolved_host = validate_lan_target(host_target)
            resolution_src = "explicit"
        else:
            resolved_host, resolution_src = resolve_node_target(
                clean_nid, hive_snapshot_path=self.hive_snapshot_path
            )

        clean_remote_cmd: Optional[str] = None
        if remote_cmd is not None and str(remote_cmd).strip():
            clean_remote_cmd = validate_remote_command(remote_cmd)

        cur = float(now) if now is not None else time.time()
        session_id = f"rem-{secrets.token_hex(6)}"
        lease = RemoteSessionLease(
            session_id=session_id,
            node_id=clean_nid,
            host_target=resolved_host,
            ssh_user=clean_user,
            ssh_port=clean_port,
            reason=clean_reason,
            requested_by=clean_requester,
            ttl_minutes=clean_ttl,
            status="pending_approval",
            ai_recommended=ai_recommended,
            created_at=cur,
            remote_cmd=clean_remote_cmd,
        )

        with self._lock:
            self._expire_stale_locked(now=cur)
            self._sessions[session_id] = lease
            self._save_sessions()
            self._append_audit(
                "session_requested",
                {
                    "session_id": session_id,
                    "node_id": clean_nid,
                    "host_target": resolved_host,
                    "resolution_source": resolution_src,
                    "ssh_user": clean_user,
                    "ssh_port": clean_port,
                    "ttl_minutes": clean_ttl,
                    "requested_by": clean_requester,
                    "ai_recommended": ai_recommended,
                    "reason": clean_reason,
                    "has_remote_cmd": bool(clean_remote_cmd),
                },
            )
        return lease

    def approve_session(
        self,
        session_id: str,
        *,
        approved_by: str = "host_operator",
        now: Optional[float] = None,
    ) -> RemoteSessionLease:
        """Grant human operator approval and activate the time-boxed session lease."""
        approver = re.sub(r"[^A-Za-z0-9:._-]", "", str(approved_by or "")).strip()
        if not approver or approver.lower().startswith(("ai:", "agent:", "ollama:", "auto")):
            raise RemoteAdminError("Remote admin sessions can only be approved by a human operator.")

        cur = float(now) if now is not None else time.time()
        with self._lock:
            self._expire_stale_locked(now=cur)
            lease = self._sessions.get(session_id)
            if lease is None:
                raise RemoteAdminError(f"Unknown session_id: {session_id}")
            if lease.status != "pending_approval":
                raise RemoteAdminError(f"Session {session_id} cannot be approved (status={lease.status})")

            lease.status = "active"
            lease.approved_by = approver
            lease.approved_at = cur
            lease.expires_at = cur + (lease.ttl_minutes * 60.0)
            self._save_sessions()
            self._append_audit(
                "session_approved",
                {
                    "session_id": session_id,
                    "node_id": lease.node_id,
                    "host_target": lease.host_target,
                    "approved_by": approver,
                    "expires_at": lease.expires_at,
                },
            )
            return lease

    def deny_session(
        self,
        session_id: str,
        *,
        denied_by: str = "host_operator",
        reason: str = "Denied by operator",
        now: Optional[float] = None,
    ) -> RemoteSessionLease:
        cur = float(now) if now is not None else time.time()
        with self._lock:
            lease = self._sessions.get(session_id)
            if lease is None:
                raise RemoteAdminError(f"Unknown session_id: {session_id}")
            if lease.status != "pending_approval":
                raise RemoteAdminError(f"Session {session_id} cannot be denied (status={lease.status})")
            lease.status = "denied"
            lease.closed_at = cur
            self._save_sessions()
            self._append_audit(
                "session_denied",
                {
                    "session_id": session_id,
                    "node_id": lease.node_id,
                    "denied_by": denied_by,
                    "reason": str(reason)[:200],
                },
            )
            return lease

    def revoke_session(
        self,
        session_id: str,
        *,
        revoked_by: str = "host_operator",
        reason: str = "Revoked by operator",
        now: Optional[float] = None,
    ) -> RemoteSessionLease:
        """Immediately revoke an active or pending session and terminate any tracked process."""
        cur = float(now) if now is not None else time.time()
        with self._lock:
            lease = self._sessions.get(session_id)
            if lease is None:
                raise RemoteAdminError(f"Unknown session_id: {session_id}")
            if lease.status in ("revoked", "closed", "denied"):
                return lease
            lease.status = "revoked"
            lease.closed_at = cur
            self._terminate_proc_locked(session_id)
            self._save_sessions()
            self._append_audit(
                "session_revoked",
                {
                    "session_id": session_id,
                    "node_id": lease.node_id,
                    "revoked_by": revoked_by,
                    "reason": str(reason)[:200],
                },
            )
            return lease

    def close_session(self, session_id: str, *, now: Optional[float] = None) -> RemoteSessionLease:
        cur = float(now) if now is not None else time.time()
        with self._lock:
            lease = self._sessions.get(session_id)
            if lease is None:
                raise RemoteAdminError(f"Unknown session_id: {session_id}")
            lease.status = "closed"
            lease.closed_at = cur
            self._terminate_proc_locked(session_id)
            self._save_sessions()
            self._append_audit(
                "session_closed",
                {"session_id": session_id, "node_id": lease.node_id},
            )
            return lease

    def get_session(self, session_id: str, *, now: Optional[float] = None) -> Optional[RemoteSessionLease]:
        with self._lock:
            self._expire_stale_locked(now=now)
            return self._sessions.get(session_id)

    def list_sessions(self, *, include_closed: bool = False, now: Optional[float] = None) -> List[Dict[str, Any]]:
        with self._lock:
            self._expire_stale_locked(now=now)
            out: List[Dict[str, Any]] = []
            for lease in sorted(self._sessions.values(), key=lambda x: x.created_at, reverse=True):
                if not include_closed and lease.status not in ("pending_approval", "active"):
                    continue
                out.append(lease.to_dict(now=now))
            return out

    def build_ssh_argv(
        self,
        lease: RemoteSessionLease,
        *,
        interactive: bool = True,
        remote_cmd: Optional[str] = None,
        identity_file: Optional[str] = None,
    ) -> List[str]:
        """
        Build a zero-shell key-only SSH argument vector for an approved session lease.
        Enforces PubkeyAuthentication=yes, PasswordAuthentication=no, and '--' delimiter.
        """
        target = validate_lan_target(lease.host_target)
        user = validate_ssh_user(lease.ssh_user)
        port = validate_ssh_port(lease.ssh_port)

        ssh_bin = shutil.which("ssh") or "/usr/bin/ssh"
        argv: List[str] = [
            ssh_bin,
            "-p",
            str(port),
            "-o",
            "PubkeyAuthentication=yes",
            "-o",
            "PasswordAuthentication=no",
            "-o",
            "KbdInteractiveAuthentication=no",
            "-o",
            "ChallengeResponseAuthentication=no",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "ServerAliveInterval=30",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            "StrictHostKeyChecking=accept-new",
        ]
        if not interactive:
            argv.extend(["-o", "BatchMode=yes"])
        if identity_file:
            clean_id = str(identity_file).strip()
            if clean_id.startswith("-"):
                raise RemoteAdminError(f"Invalid SSH identity_file: {identity_file!r}")
            argv.extend(["-i", clean_id, "-o", "IdentitiesOnly=yes"])

        argv.extend(["--", f"{user}@{target}"])
        if remote_cmd is not None:
            argv.append(validate_remote_command(remote_cmd))
        return argv

    def _require_active_lease_locked(self, session_id: str, *, now: Optional[float] = None) -> RemoteSessionLease:
        self._expire_stale_locked(now=now)
        lease = self._sessions.get(session_id)
        if lease is None:
            raise RemoteAdminError(f"Unknown session_id: {session_id}")
        if lease.status != "active":
            raise RemoteAdminError(
                f"Session {session_id} is not active (status={lease.status}). Explicit operator approval is required."
            )
        return lease

    def launch_tunnel_console(
        self,
        session_id: str,
        *,
        identity_file: Optional[str] = None,
        dry_run: bool = False,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Pop up a standalone desktop terminal window running the specialized
        BashCraft Remote Admin Tunnel console (`bashcraft tunnel <session_id>`),
        providing multiplexed key-only LAN SSH, remote kernel commands, local CLI
        invocation, and an interactive local AI Co-Pilot.
        """
        with self._lock:
            lease = self._require_active_lease_locked(session_id, now=now)
            ssh_argv = self.build_ssh_argv(lease, interactive=True, identity_file=identity_file)
            py_bin = sys.executable or shutil.which("python3") or "/usr/bin/python3"
            tunnel_argv: List[str] = [py_bin, "-m", "bashcraft.cli", "tunnel", lease.session_id]
            if identity_file:
                clean_id = str(identity_file).strip()
                if clean_id.startswith("-"):
                    raise RemoteAdminError(f"Invalid SSH identity_file: {identity_file!r}")
                tunnel_argv.extend(["--identity", clean_id])
            if self.state_file_path != DEFAULT_STATE_FILE:
                tunnel_argv.extend(["--state-file", str(self.state_file_path)])
            if self.audit_ledger_path != DEFAULT_AUDIT_LEDGER:
                tunnel_argv.extend(["--audit-ledger", str(self.audit_ledger_path)])

            title = f"BashCraft Tunnel [{lease.session_id}] {lease.ssh_user}@{lease.node_id}"
            term = detect_terminal_emulator()
            if term is not None:
                term_bin, term_flags = term
                launch_argv = [term_bin] + [f.format(title=title) for f in term_flags] + tunnel_argv
                mode = "popup_tunnel_window"
            else:
                launch_argv = tunnel_argv
                mode = "tty_tunnel_console"

            if dry_run:
                self._append_audit(
                    "tunnel_launch_dry_run",
                    {
                        "session_id": lease.session_id,
                        "node_id": lease.node_id,
                        "host_target": lease.host_target,
                        "mode": mode,
                        "argv": launch_argv,
                    },
                )
                return {
                    "ok": True,
                    "dry_run": True,
                    "session_id": lease.session_id,
                    "node_id": lease.node_id,
                    "host_target": lease.host_target,
                    "mode": mode,
                    "argv": launch_argv,
                    "ssh_argv": ssh_argv,
                    "remaining_seconds": lease.remaining_seconds(now=now),
                }

            try:
                proc = subprocess.Popen(launch_argv, start_new_session=True)
            except OSError as exc:
                self._append_audit(
                    "tunnel_launch_failed",
                    {"session_id": lease.session_id, "error": str(exc)},
                )
                return {"ok": False, "session_id": lease.session_id, "error": f"Failed to launch tunnel window: {exc}"}

            lease.pid = proc.pid
            self._procs[lease.session_id] = proc
            self._save_sessions()
            self._append_audit(
                "tunnel_window_started",
                {
                    "session_id": lease.session_id,
                    "node_id": lease.node_id,
                    "host_target": lease.host_target,
                    "mode": mode,
                    "pid": proc.pid,
                },
            )
            return {
                "ok": True,
                "session_id": lease.session_id,
                "node_id": lease.node_id,
                "host_target": lease.host_target,
                "mode": mode,
                "pid": proc.pid,
                "argv": launch_argv,
                "ssh_argv": ssh_argv,
                "remaining_seconds": lease.remaining_seconds(now=now),
            }

    def launch_interactive_terminal(
        self,
        session_id: str,
        *,
        identity_file: Optional[str] = None,
        dry_run: bool = False,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Open an interactive key-only SSH terminal window to the target node for an
        active, operator-approved lease.
        """
        with self._lock:
            lease = self._require_active_lease_locked(session_id, now=now)
            ssh_argv = self.build_ssh_argv(lease, interactive=True, identity_file=identity_file)
            title = f"BashCraft Admin [{lease.session_id}] {lease.ssh_user}@{lease.node_id}"
            term = detect_terminal_emulator()
            if term is not None:
                term_bin, term_flags = term
                launch_argv = [term_bin] + [f.format(title=title) for f in term_flags] + ssh_argv
                mode = "desktop_terminal"
            else:
                launch_argv = ssh_argv
                mode = "tty_ssh"

            if dry_run:
                self._append_audit(
                    "session_launch_dry_run",
                    {
                        "session_id": lease.session_id,
                        "node_id": lease.node_id,
                        "host_target": lease.host_target,
                        "mode": mode,
                        "argv": launch_argv,
                    },
                )
                return {
                    "ok": True,
                    "dry_run": True,
                    "session_id": lease.session_id,
                    "node_id": lease.node_id,
                    "host_target": lease.host_target,
                    "mode": mode,
                    "argv": launch_argv,
                    "remaining_seconds": lease.remaining_seconds(now=now),
                }

            try:
                proc = subprocess.Popen(launch_argv)
            except OSError as exc:
                self._append_audit(
                    "session_launch_failed",
                    {"session_id": lease.session_id, "error": str(exc)},
                )
                return {"ok": False, "session_id": lease.session_id, "error": f"Failed to launch terminal: {exc}"}

            lease.pid = proc.pid
            self._procs[lease.session_id] = proc
            self._save_sessions()
            self._append_audit(
                "session_started",
                {
                    "session_id": lease.session_id,
                    "node_id": lease.node_id,
                    "host_target": lease.host_target,
                    "mode": mode,
                    "pid": proc.pid,
                },
            )
            return {
                "ok": True,
                "session_id": lease.session_id,
                "node_id": lease.node_id,
                "host_target": lease.host_target,
                "mode": mode,
                "pid": proc.pid,
                "argv": launch_argv,
                "remaining_seconds": lease.remaining_seconds(now=now),
            }

    def execute_remote_command(
        self,
        session_id: str,
        remote_cmd: str,
        *,
        identity_file: Optional[str] = None,
        timeout_sec: float = 30.0,
        dry_run: bool = False,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Execute a single audited, operator-approved recovery command over key-only
        SSH (`BatchMode=yes`) within an active session lease.
        """
        clean_cmd = validate_remote_command(remote_cmd)
        with self._lock:
            lease = self._require_active_lease_locked(session_id, now=now)
            ssh_argv = self.build_ssh_argv(
                lease, interactive=False, remote_cmd=clean_cmd, identity_file=identity_file
            )
            if dry_run:
                self._append_audit(
                    "command_dry_run",
                    {"session_id": lease.session_id, "node_id": lease.node_id, "command": clean_cmd},
                )
                return {
                    "ok": True,
                    "dry_run": True,
                    "session_id": lease.session_id,
                    "node_id": lease.node_id,
                    "command": clean_cmd,
                    "argv": ssh_argv,
                }

        try:
            proc = subprocess.run(ssh_argv, capture_output=True, text=True, timeout=timeout_sec, check=False)
            out = (proc.stdout or "").strip()
            err = (proc.stderr or "").strip()
            combined = (out + ("\n" + err if err else "")).strip() or "(no output)"
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            rc = 124
            combined = f"Remote SSH command timed out after {timeout_sec}s"
        except OSError as exc:
            rc = 127
            combined = f"SSH execution failed: {exc}"

        with self._lock:
            cmd_entry = {
                "ts": round(time.time(), 3),
                "command": clean_cmd,
                "returncode": rc,
                "output_preview": combined[:500],
            }
            lease.commands_run.append(cmd_entry)
            self._save_sessions()
            self._append_audit(
                "command_executed",
                {
                    "session_id": lease.session_id,
                    "node_id": lease.node_id,
                    "host_target": lease.host_target,
                    "command": clean_cmd,
                    "returncode": rc,
                },
            )
        return {
            "ok": rc == 0,
            "session_id": lease.session_id,
            "node_id": lease.node_id,
            "host_target": lease.host_target,
            "command": clean_cmd,
            "returncode": rc,
            "output": combined[:4000],
        }
