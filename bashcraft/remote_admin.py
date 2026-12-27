"""
Integrated Remote Admin Intervention for BashCraft.

Provides ephemeral, time-boxed, key-only LAN SSH terminal, recovery command
intervention, and strictly one-way Host -> Node file transfer over the
multiplexed SSH tunnel when AI/automated recovery fails on a paired FritShield node.

Security model:
- Strictly human-operator initiated / approved (never AI-autonomous).
- LAN / loopback / mDNS (.local) targets only — prevents arbitrary public-host
  pivoting and SSH option injection (leading '-' rejected, '--' enforced).
- Key-only SSH authentication (PasswordAuthentication=no,
  KbdInteractiveAuthentication=no, PubkeyAuthentication=yes).
- Strict transport lockdown (ForwardAgent=no, ForwardX11=no,
  ClearAllForwardings=yes, Tunnel=no, PermitLocalCommand=no).
- Strictly one-way Host -> Node file transfers over the existing ControlMaster
  SSH connection (Node -> Host downloads/pulls are forbidden and audited).
- Zero-shell execution (shell=False) for all subprocess invocations.
- Pull-only boundary & destructive-pattern guardrails enforced on one-shot
  remote recovery commands and local transfer sources.
- Tamper-evident SHA-256 hash-chained JSONL audit log for every lease event.
"""

from __future__ import annotations

import getpass
import hashlib
import ipaddress
import json
import os
import posixpath
import pwd
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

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

FORBIDDEN_TRANSFER_BASENAMES = frozenset(
    {
        "release.sh",
        "sync-status.sh",
        "mirror_sftp.py",
        "sync-all-repos.py",
        "shadow",
        "gshadow",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
    }
)

SENSITIVE_HOST_PATHS: Tuple[Path, ...] = (
    Path("/etc/shadow"),
    Path("/etc/gshadow"),
    Path("/etc/sudoers"),
    Path("/etc/sudoers.d"),
    Path("/etc/sentinel-healer/hive_tokens"),
    Path("/etc/sentinel-healer/vault"),
)

FORBIDDEN_REMOTE_DEST_PREFIXES = ("/dev", "/proc", "/sys")
FORBIDDEN_REMOTE_DEST_EXACT = frozenset({"/etc/shadow", "/etc/gshadow", "/etc/sudoers"})
MAX_TRANSFER_WALK_ENTRIES = 250000
MAX_INLINE_SHA256_BYTES = 512 * 1024 * 1024  # 512 MiB threshold for single-pass large backup transfers

SSH_HARDENING_OPTIONS: Tuple[str, ...] = (
    "-o", "PubkeyAuthentication=yes",
    "-o", "PasswordAuthentication=no",
    "-o", "KbdInteractiveAuthentication=no",
    "-o", "ChallengeResponseAuthentication=no",
    "-o", "ForwardAgent=no",
    "-o", "ForwardX11=no",
    "-o", "ClearAllForwardings=yes",
    "-o", "Tunnel=no",
    "-o", "PermitLocalCommand=no",
    "-o", "ConnectTimeout=10",
    "-o", "ServerAliveInterval=30",
    "-o", "ServerAliveCountMax=3",
    "-o", "StrictHostKeyChecking=accept-new",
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
    transfers: List[Dict[str, Any]] = field(default_factory=list)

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
    if re.search(r"(?:^|[;&|]\s*)ssh\b[^\n;&|]*(?:\s-R\b|\bremoteforward\b)", clean, re.IGNORECASE):
        raise RemoteAdminError(
            "Blocked by One-Way Tunnel Policy: reverse SSH forwarding (-R / RemoteForward) is forbidden."
        )
    return clean


def control_socket_path(session_id: str) -> Path:
    """Return a short, user-private (0700) Unix socket path for SSH ControlMaster multiplexing."""
    safe_id = re.sub(r"[^A-Za-z0-9_-]", "", str(session_id or ""))[:24] or "sess"
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg and os.path.isdir(xdg) and os.access(xdg, os.W_OK):
        base = Path(xdg)
    else:
        base = Path(tempfile.gettempdir()) / f"bc-{os.getuid()}"
        base.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.chmod(base, 0o700)
        except OSError:
            pass
    return base / f"bc-{safe_id}.sock"


def _is_within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _check_single_local_path_allowed(resolved: Path) -> None:
    """Enforce Host->Node security boundaries on a resolved local Host path."""
    for sensitive in SENSITIVE_HOST_PATHS:
        try:
            sens_res = sensitive.resolve()
        except OSError:
            sens_res = sensitive
        if resolved == sens_res or _is_within(resolved, sens_res):
            raise RemoteAdminError(
                f"Blocked: transferring protected Host security path {resolved} to a node is forbidden."
            )

    # Protect Host ~/.ssh private keys & config (allow explicit *.pub public keys only)
    ssh_dir = Path.home() / ".ssh"
    try:
        ssh_dir_res = ssh_dir.resolve()
    except OSError:
        ssh_dir_res = ssh_dir
    if resolved == ssh_dir_res:
        raise RemoteAdminError("Blocked: transferring Host ~/.ssh directory to a node is forbidden.")
    if _is_within(resolved, ssh_dir_res):
        if not (resolved.is_file() and resolved.suffix.lower() == ".pub"):
            raise RemoteAdminError(
                f"Blocked: transferring Host SSH private key or config ({resolved.name}) to a node is forbidden (only *.pub keys are permitted)."
            )

    # Protect website-sentinel-agent SFTP credential .env
    if resolved.name == ".env" and "website-sentinel-agent" in resolved.parts:
        raise RemoteAdminError(
            "Blocked: transferring website-sentinel-agent/.env credentials to a node is forbidden."
        )

    # Block maintainer push/release scripts and raw private key filenames
    if resolved.name.lower() in FORBIDDEN_TRANSFER_BASENAMES:
        raise RemoteAdminError(
            f"Blocked by Host -> Node Security Policy: transferring {resolved.name!r} to a node is forbidden."
        )


def _looks_like_remote_spec(token: str) -> bool:
    """Return True if an operand looks like a remote SCP/SFTP/rsync host:path or URI spec."""
    tok = str(token or "").strip()
    if not tok:
        return False
    low = tok.lower()
    if low.startswith(("scp://", "sftp://", "ssh://", "rsync://")):
        return True
    if tok.startswith(("/", "./", "../", "~")):
        return False
    if re.match(r"^(?:\$\{?BASHCRAFT_TUNNEL_(?:TARGET|HOST)\}?|[A-Za-z0-9._-]+(?:@[A-Za-z0-9._-]+)?):", tok):
        return True
    return False


def validate_local_transfer_source(
    local_path: Union[str, Path],
    *,
    base_dir: Optional[Path] = None,
) -> Path:
    """
    Validate a local Host file or directory for strictly one-way Host -> Node transfer.
    Rejects remote specs, flag injection, non-regular/special devices, maintainer push
    scripts, and Host private keys (including via symlink or directory traversal).
    """
    raw = str(local_path or "").strip()
    if not raw:
        raise RemoteAdminError("Local source path cannot be empty.")
    if len(raw) > 1024 or any(ch in raw for ch in ("\x00", "\n", "\r")):
        raise RemoteAdminError("Local source path contains invalid characters or exceeds 1024 chars.")
    if raw.startswith("-"):
        raise RemoteAdminError(f"Unsafe local source path starting with '-': {raw!r}")

    expanded = Path(os.path.expanduser(raw))
    candidate = expanded if expanded.is_absolute() else ((base_dir or Path.cwd()) / expanded)

    if _looks_like_remote_spec(raw) and not candidate.exists():
        raise RemoteAdminError(
            f"Blocked: source {raw!r} looks like a remote path. "
            "BashCraft Tunnel strictly permits Host -> Node transfers only (Node -> Host is forbidden)."
        )

    if not candidate.exists():
        raise RemoteAdminError(f"Local Host file or directory does not exist: {candidate}")

    try:
        resolved = candidate.resolve(strict=True)
        st = resolved.stat()
    except OSError as exc:
        raise RemoteAdminError(f"Cannot access local Host path {candidate}: {exc}") from exc

    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        raise RemoteAdminError(
            f"Blocked: {resolved} is not a regular file or directory (special devices/sockets/FIFOs cannot be transferred)."
        )

    _check_single_local_path_allowed(resolved)

    if stat.S_ISDIR(st.st_mode):
        checked = 0
        for root, dirs, files in os.walk(resolved, followlinks=False):
            root_path = Path(root)
            for name in list(dirs) + list(files):
                checked += 1
                if checked > MAX_TRANSFER_WALK_ENTRIES:
                    raise RemoteAdminError(
                        f"Directory {resolved} exceeds safety limit ({MAX_TRANSFER_WALK_ENTRIES} entries); archive it first."
                    )
                entry = root_path / name
                if entry.is_symlink():
                    try:
                        target = entry.resolve(strict=True)
                    except OSError:
                        continue
                    _check_single_local_path_allowed(target)
                else:
                    _check_single_local_path_allowed(entry)

    return resolved


def validate_remote_transfer_dest(
    remote_dest: Optional[str],
    *,
    default_dir: Optional[str] = None,
    remote_home: Optional[str] = None,
) -> str:
    """
    Validate and normalize a destination path on the target node for Host -> Node upload.
    Prevents option injection, 3-way remote bouncing, shell metacharacters, and writes to
    protected kernel/system paths.
    """
    raw = str(remote_dest or "").strip()
    if not raw:
        raw = str(default_dir or "").strip() or "."

    if len(raw) > 1024 or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise RemoteAdminError("Remote destination path contains control characters or exceeds 1024 chars.")
    if raw.startswith("-"):
        raise RemoteAdminError(f"Unsafe remote destination starting with '-': {raw!r}")
    if "://" in raw or _looks_like_remote_spec(raw):
        raise RemoteAdminError(
            f"Blocked: remote destination {raw!r} must be a path on the target node (no remote URI or host bounce)."
        )
    for bad_meta in (";", "|", "&", "`", "$(", ">", "<"):
        if bad_meta in raw:
            raise RemoteAdminError(f"Unsafe character {bad_meta!r} in remote destination path: {raw!r}")

    clean_home = str(remote_home or "").strip().rstrip("/")
    clean_default = str(default_dir or "").strip()

    if raw == "~":
        raw = clean_home if clean_home.startswith("/") else "."
    elif raw.startswith("~/"):
        sub = raw[2:]
        if clean_home.startswith("/"):
            raw = f"{clean_home}/{sub}" if sub else clean_home
        else:
            raw = sub or "."
    elif not raw.startswith("/") and clean_default.startswith("/"):
        trailing_slash = raw.endswith("/")
        joined = posixpath.normpath(posixpath.join(clean_default, raw))
        if trailing_slash and not joined.endswith("/"):
            joined += "/"
        raw = joined

    norm = posixpath.normpath(raw)
    if norm in FORBIDDEN_REMOTE_DEST_EXACT or any(
        norm == pref or norm.startswith(pref + "/") for pref in FORBIDDEN_REMOTE_DEST_PREFIXES
    ):
        raise RemoteAdminError(f"Blocked: refusing file transfer to protected remote system path {raw!r}.")

    base_name = posixpath.basename(norm).lower()
    if base_name in FORBIDDEN_TRANSFER_BASENAMES:
        raise RemoteAdminError(
            f"Blocked by Pull-Only Security Boundary: destination filename {base_name!r} is forbidden."
        )

    return raw


def _split_shell_segments(cmd: str) -> List[Tuple[str, str]]:
    """Split a local shell command string on top-level separators; returns [(segment, trailing_sep), ...]."""
    segments: List[Tuple[str, str]] = []
    buf: List[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if ch == ";":
                seg = "".join(buf).strip()
                if seg:
                    segments.append((seg, ";"))
                buf = []
                i += 1
                continue
            if ch in ("&", "|") and i + 1 < n and cmd[i + 1] == ch:
                seg = "".join(buf).strip()
                if seg:
                    segments.append((seg, ch + ch))
                buf = []
                i += 2
                continue
            if ch == "|":
                seg = "".join(buf).strip()
                if seg:
                    segments.append((seg, "|"))
                buf = []
                i += 1
                continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segments.append((tail, ""))
    return segments


def _extract_scp_rsync_positionals(args: Sequence[str], *, is_rsync: bool) -> Tuple[List[str], bool]:
    """Extract positional source/dest operands from scp/rsync argv tokens; returns (positionals, has_three_way)."""
    scp_val_opts = {"-c", "-D", "-F", "-i", "-J", "-l", "-o", "-P", "-S", "-X"}
    rsync_val_opts = {
        "-e", "--rsh", "-T", "--temp-dir", "-f", "--filter", "--exclude", "--include",
        "--exclude-from", "--include-from", "--files-from", "--bwlimit", "--port",
        "--chmod", "--chown", "--log-file", "--out-format", "--compare-dest",
        "--copy-dest", "--link-dest", "--backup-dir", "--suffix",
    }
    val_opts = rsync_val_opts if is_rsync else scp_val_opts
    pos: List[str] = []
    has_three_way = False
    after_dd = False
    i = 0
    while i < len(args):
        tok = args[i]
        if after_dd:
            pos.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if not is_rsync and tok == "-3":
            has_three_way = True
            i += 1
            continue
        if tok in val_opts:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        pos.append(tok)
        i += 1
    return pos, has_three_way


def validate_no_reverse_transfer(cmd: str, *, host_target: Optional[str] = None) -> str:
    """
    Enforce strictly one-way Host -> Node transfer policy on `:local` tunnel commands.
    Blocks bidirectional sftp, Node -> Host scp/rsync pulls, reverse SSH port forwarding,
    SSH-streamed file downloads, and direct curl/wget pulls from the target LAN node.
    Allows normal Host admin tools (`ssh-copy-id`, `ssh-add`, `ls`, `cd`, etc.).
    """
    clean = validate_remote_command(cmd)
    segments = _split_shell_segments(clean)
    norm_host = str(host_target or "").strip().lower()
    is_loopback_target = norm_host in ("127.0.0.1", "::1", "localhost")

    for seg, trailing_sep in segments:
        try:
            tokens = shlex.split(seg)
        except ValueError:
            tokens = seg.split()
        if not tokens:
            continue

        # Strip leading wrappers like env / sudo / pkexec / VAR=VAL
        t_idx = 0
        while t_idx < len(tokens):
            tok = tokens[t_idx]
            base_tok = os.path.basename(tok).lower()
            if base_tok in ("sudo", "pkexec", "env", "command", "nohup", "time"):
                t_idx += 1
                continue
            if "=" in tok and not tok.startswith("-") and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
                t_idx += 1
                continue
            break
        if t_idx >= len(tokens):
            continue

        prog = os.path.basename(tokens[t_idx]).lower()
        rest = tokens[t_idx + 1 :]

        if prog == "sftp":
            raise RemoteAdminError(
                "Blocked by One-Way Tunnel Policy: bidirectional 'sftp' is forbidden in BashCraft Tunnel. "
                "Use ':send <local_path> [remote_dest]' for Host -> Node file transfers."
            )

        if prog in ("scp", "rsync"):
            pos, has_three_way = _extract_scp_rsync_positionals(rest, is_rsync=(prog == "rsync"))
            if has_three_way:
                raise RemoteAdminError(
                    "Blocked by One-Way Tunnel Policy: 3-way scp (-3) is forbidden in BashCraft Tunnel."
                )
            sources = pos[:-1] if len(pos) >= 2 else pos
            if any(_looks_like_remote_spec(src) for src in sources):
                raise RemoteAdminError(
                    f"Blocked by One-Way Tunnel Policy: Node -> Host file transfer via '{prog}' is forbidden. "
                    "BashCraft Tunnel only permits Host -> Node transfers (use ':send <local_path> [remote_dest]')."
                )

        if prog == "ssh":
            # Block reverse port forwarding or piping/redirecting remote SSH output to Host files
            if any(a == "-R" or a.startswith("-R") or "remoteforward" in a.lower() for a in rest):
                raise RemoteAdminError(
                    "Blocked by One-Way Tunnel Policy: reverse SSH forwarding (-R / RemoteForward) is forbidden."
                )
            has_redirect = bool(re.search(r"(?:^|\s)\d?>>?\s*\S", seg))
            if has_redirect or trailing_sep == "|":
                raise RemoteAdminError(
                    "Blocked by One-Way Tunnel Policy: redirecting or piping 'ssh' output to Host files is forbidden "
                    "(Node -> Host transfer protection). Use ':send <local_path> [remote_dest]' for Host -> Node transfers."
                )

        if prog in ("curl", "wget") and norm_host and not is_loopback_target:
            if norm_host in seg.lower() or "bashcraft_tunnel_host" in seg.lower():
                raise RemoteAdminError(
                    f"Blocked by One-Way Tunnel Policy: pulling files from target node {host_target!r} via '{prog}' is forbidden."
                )

    return clean


def _measure_local_sources(
    paths: Sequence[Path],
    *,
    compute_sha256: Optional[bool] = None,
    max_inline_sha256_bytes: int = MAX_INLINE_SHA256_BYTES,
) -> Tuple[int, int, Optional[str], bool]:
    """
    Compute (file_count, total_bytes, sha256_for_single_file, sha256_skipped_large_file).
    For multi-GB backup files (> max_inline_sha256_bytes), pre-transfer hashing is skipped
    by default unless compute_sha256=True so degraded/backup drives are read in a single pass.
    """
    file_count = 0
    total_bytes = 0
    for p in paths:
        if p.is_file():
            file_count += 1
            total_bytes += p.stat().st_size
        elif p.is_dir():
            for root, _dirs, files in os.walk(p, followlinks=False):
                for fn in files:
                    fp = Path(root) / fn
                    try:
                        if not fp.is_symlink():
                            file_count += 1
                            total_bytes += fp.stat().st_size
                    except OSError:
                        pass
    sha256_hex: Optional[str] = None
    sha256_skipped_large = False
    if len(paths) == 1 and paths[0].is_file():
        if compute_sha256 is False:
            sha256_hex = None
        elif compute_sha256 is None and total_bytes > max_inline_sha256_bytes:
            sha256_skipped_large = True
        else:
            h = hashlib.sha256()
            with paths[0].open("rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
            sha256_hex = h.hexdigest()
    return file_count, total_bytes, sha256_hex, sha256_skipped_large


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


_GENERIC_NODE_PREFIXES = frozenset(
    {
        "laptop",
        "desktop",
        "workstation",
        "ws",
        "node",
        "host",
        "server",
        "client",
        "mobileman",
        "phone",
        "android",
        "ubuntu",
        "debian",
        "linux",
        "pc",
        "vm",
        "test",
        "sandbox",
        "fritshield",
        "sentinel",
        "fritnet",
        "unity",
        "bashcraft",
        "hive",
        "root",
        "nobody",
        "daemon",
    }
)
COMMON_LAN_SSH_USERS: Tuple[str, ...] = ("ubuntu", "debian", "admin", "fritshield", "user")


def session_has_verified_ssh_auth(session_item: Dict[str, Any]) -> bool:
    """
    Return True only if a recorded BashCraft session actually authenticated over SSH
    (at least one remote command or file transfer exited with returncode == 0).
    Prevents failed `Permission denied` (rc=255) sessions from poisoning future username inference.
    """
    if not isinstance(session_item, dict):
        return False
    for cmd in session_item.get("commands_run") or []:
        if isinstance(cmd, dict) and cmd.get("returncode") == 0:
            return True
    for xfer in session_item.get("transfers") or []:
        if isinstance(xfer, dict) and xfer.get("returncode") == 0:
            return True
    return False


def _extract_hostname_user_prefix(node_id: str) -> Optional[str]:
    clean = str(node_id or "").strip()
    if clean.lower().endswith(".local"):
        clean = clean[:-6]
    if "-" in clean:
        prefix = clean.split("-", 1)[0].strip()
        if (
            prefix
            and prefix.islower()
            and len(prefix) >= 2
            and prefix not in _GENERIC_NODE_PREFIXES
            and SSH_USER_RE.match(prefix)
        ):
            return prefix
    return None


def _read_reported_ssh_user_from_snapshot(
    node_id: str,
    *,
    hive_snapshot_path: Path = DEFAULT_HIVE_SNAPSHOT,
) -> Optional[str]:
    if not hive_snapshot_path.is_file():
        return None
    try:
        snap = json.loads(hive_snapshot_path.read_text(encoding="utf-8"))
        for section in ("connected_nodes", "registered_nodes"):
            for item in snap.get(section) or []:
                if not isinstance(item, dict) or str(item.get("node_id") or "") != node_id:
                    continue
                sec = item.get("security_telemetry") if isinstance(item.get("security_telemetry"), dict) else {}
                for raw in (item.get("ssh_user"), sec.get("ssh_user"), sec.get("primary_user")):
                    cand = str(raw or "").strip()
                    if cand and SSH_USER_RE.match(cand):
                        return cand
    except Exception:
        pass
    return None


def probe_lan_ssh_user(
    host_target: str,
    candidates: Sequence[str],
    *,
    ssh_port: int = 22,
    identity_file: Optional[str] = None,
    timeout_sec: float = 2.5,
) -> Optional[str]:
    """
    Fast, zero-shell BatchMode key-only probe across candidate usernames on a validated
    LAN host so generic-hostname nodes (e.g. `fritshield-node-test` with login `ubuntu`)
    automatically resolve the authorized account without password prompts.
    """
    try:
        target = validate_lan_target(host_target)
        port = validate_ssh_port(ssh_port)
    except RemoteAdminError:
        return None

    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        return None

    seen: set[str] = set()
    ordered: List[str] = []
    for raw in candidates:
        cand = str(raw or "").strip()
        if cand and cand not in seen and SSH_USER_RE.match(cand):
            seen.add(cand)
            ordered.append(cand)
    if not ordered:
        return None

    id_flags: List[str] = []
    if identity_file:
        clean_id = str(identity_file).strip()
        if clean_id.startswith("-"):
            return None
        id_flags = ["-i", clean_id, "-o", "IdentitiesOnly=yes"]

    for cand in ordered:
        argv: List[str] = [
            ssh_bin,
            "-p",
            str(port),
            "-o",
            "BatchMode=yes",
            "-o",
            "PubkeyAuthentication=yes",
            "-o",
            "PasswordAuthentication=no",
            "-o",
            "KbdInteractiveAuthentication=no",
            "-o",
            "ChallengeResponseAuthentication=no",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ForwardX11=no",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "Tunnel=no",
            "-o",
            "PermitLocalCommand=no",
            "-o",
            "ConnectTimeout=2",
            "-o",
            "StrictHostKeyChecking=accept-new",
            *id_flags,
            "--",
            f"{cand}@{target}",
            "true",
        ]
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_sec, check=False)
            if proc.returncode == 0:
                return cand
            err_low = ((proc.stderr or "") + "\n" + (proc.stdout or "")).lower()
            if any(
                net_err in err_low
                for net_err in (
                    "no route to host",
                    "connection refused",
                    "network is unreachable",
                    "connection timed out",
                    "operation timed out",
                    "could not resolve hostname",
                    "name or service not known",
                )
            ):
                # Target host/sshd itself is unreachable — don't waste time probing further users.
                return None
        except subprocess.TimeoutExpired:
            return None
        except OSError:
            return None
    return None


def infer_default_ssh_user(
    node_id: str,
    *,
    state_file_path: Path = DEFAULT_STATE_FILE,
    hive_snapshot_path: Path = DEFAULT_HIVE_SNAPSHOT,
    host_target: Optional[str] = None,
    ssh_port: int = 22,
    probe_lan: bool = False,
) -> str:
    """
    Pick a smart default SSH username for a paired node:
    1. Telemetry-reported `ssh_user` from `hive_snapshot.json`, if present.
    2. Most recent *verified* `ssh_user` (at least one rc=0 command/transfer) for `node_id`
       in BashCraft's session state (ignoring failed Permission-denied attempts).
    3. Leading username prefix if `node_id` matches `<user>-<device>` (e.g. `alice-workstation-01`).
    4. Optional fast key-only BatchMode LAN probe across candidate usernames when `probe_lan=True`.
    5. Current local Host username fallback.
    """
    reported = _read_reported_ssh_user_from_snapshot(node_id, hive_snapshot_path=hive_snapshot_path)
    if reported:
        return reported

    verified_cand: Optional[str] = None
    try:
        if state_file_path.is_file():
            raw = json.loads(state_file_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                matching = [
                    item
                    for item in raw.values()
                    if isinstance(item, dict)
                    and str(item.get("node_id") or "") == node_id
                    and item.get("ssh_user")
                    and session_has_verified_ssh_auth(item)
                ]
                matching.sort(key=lambda x: float(x.get("created_at") or 0.0), reverse=True)
                for item in matching:
                    cand = str(item.get("ssh_user") or "").strip()
                    if SSH_USER_RE.match(cand):
                        verified_cand = cand
                        break
    except Exception:
        pass

    if verified_cand:
        return verified_cand

    prefix_cand = _extract_hostname_user_prefix(node_id)
    local_user = validate_ssh_user(None)

    if probe_lan:
        resolved_target = host_target
        if not resolved_target:
            try:
                resolved_target, _ = resolve_node_target(node_id, hive_snapshot_path=hive_snapshot_path)
            except RemoteAdminError:
                resolved_target = None
        if resolved_target:
            candidates: List[str] = []
            if prefix_cand:
                candidates.append(prefix_cand)
            candidates.append(local_user)
            candidates.extend(COMMON_LAN_SSH_USERS)
            probed = probe_lan_ssh_user(resolved_target, candidates, ssh_port=ssh_port)
            if probed:
                return probed

    if prefix_cand:
        return prefix_cand
    return local_user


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
            valid_fields = set(RemoteSessionLease.__dataclass_fields__.keys())
            for sid, item in raw.items():
                if not isinstance(item, dict):
                    continue
                filtered = {k: v for k, v in item.items() if k in valid_fields}
                self._sessions[sid] = RemoteSessionLease(**filtered)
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

    def _close_control_socket_locked(self, session_id: str) -> None:
        """Tear down any live SSH ControlMaster socket for this session so revocation is immediate."""
        sock = control_socket_path(session_id)
        if not sock.exists():
            return
        lease = self._sessions.get(session_id)
        if lease is not None:
            ssh_bin = shutil.which("ssh") or "/usr/bin/ssh"
            try:
                subprocess.run(
                    [
                        ssh_bin,
                        "-S", str(sock),
                        "-O", "exit",
                        "--",
                        f"{lease.ssh_user}@{lease.host_target}",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
            except Exception:
                pass
        try:
            if sock.exists():
                sock.unlink()
        except OSError:
            pass

    def _terminate_proc_locked(self, session_id: str) -> None:
        self._close_control_socket_locked(session_id)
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

        raw_user = str(ssh_user or "").strip()
        if raw_user:
            clean_user = validate_ssh_user(raw_user)
        else:
            clean_user = infer_default_ssh_user(
                clean_nid,
                state_file_path=self.state_file_path,
                hive_snapshot_path=self.hive_snapshot_path,
                host_target=resolved_host,
                ssh_port=clean_port,
                probe_lan=self._persist_state,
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
        Enforces PubkeyAuthentication=yes, PasswordAuthentication=no, strict forwarding
        lockdowns (ForwardAgent=no, ForwardX11=no, ClearAllForwardings=yes, Tunnel=no),
        and '--' delimiter.
        """
        target = validate_lan_target(lease.host_target)
        user = validate_ssh_user(lease.ssh_user)
        port = validate_ssh_port(lease.ssh_port)

        ssh_bin = shutil.which("ssh") or "/usr/bin/ssh"
        argv: List[str] = [
            ssh_bin,
            "-p",
            str(port),
            *SSH_HARDENING_OPTIONS,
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

    def build_scp_upload_argv(
        self,
        lease: RemoteSessionLease,
        local_sources: Sequence[Path],
        remote_dest: str,
        *,
        recursive: bool = False,
        preserve: bool = False,
        identity_file: Optional[str] = None,
        control_sock: Optional[Path] = None,
        use_legacy_scp: bool = False,
    ) -> List[str]:
        """
        Build a zero-shell, strictly one-way Host -> Node `scp` argv reusing the
        session's multiplexed SSH ControlMaster socket when available.
        Every source is a verified absolute local Host path (starting with '/'),
        and the destination is always `<user>@<lan_target>:<remote_dest>`, making
        Node -> Host downloads structurally impossible.
        """
        if not local_sources:
            raise RemoteAdminError("At least one local Host source path is required.")

        target = validate_lan_target(lease.host_target)
        user = validate_ssh_user(lease.ssh_user)
        port = validate_ssh_port(lease.ssh_port)

        scp_bin = shutil.which("scp") or "/usr/bin/scp"
        argv: List[str] = [
            scp_bin,
            "-P",
            str(port),
            "-B",
            *SSH_HARDENING_OPTIONS,
        ]
        if use_legacy_scp:
            argv.append("-O")
        if recursive:
            argv.append("-r")
        if preserve:
            argv.append("-p")
        if control_sock is not None:
            argv.extend(
                [
                    "-o", "ControlMaster=auto",
                    "-o", f"ControlPath={control_sock}",
                    "-o", "ControlPersist=120s",
                ]
            )
        if identity_file:
            clean_id = str(identity_file).strip()
            if clean_id.startswith("-"):
                raise RemoteAdminError(f"Invalid SSH identity_file: {identity_file!r}")
            argv.extend(["-i", clean_id, "-o", "IdentitiesOnly=yes"])

        argv.append("--")
        for src in local_sources:
            resolved = Path(src)
            if not resolved.is_absolute():
                raise RemoteAdminError(f"Local source must be an absolute Host path: {src}")
            argv.append(str(resolved))

        formatted_dest = shlex.quote(remote_dest) if use_legacy_scp else remote_dest
        argv.append(f"{user}@{target}:{formatted_dest}")
        return argv

    def build_rsync_upload_argv(
        self,
        lease: RemoteSessionLease,
        local_sources: Sequence[Path],
        remote_dest: str,
        *,
        recursive: bool = False,
        preserve: bool = False,
        identity_file: Optional[str] = None,
        control_sock: Optional[Path] = None,
        stream_progress: bool = False,
    ) -> List[str]:
        """
        Build a zero-shell, strictly one-way Host -> Node resumable `rsync` argv
        (`--partial -s -t`) reusing the active SSH ControlMaster socket for
        multi-GB backup container transfers.
        """
        if not local_sources:
            raise RemoteAdminError("At least one local Host source path is required.")

        rsync_bin = shutil.which("rsync")
        if not rsync_bin:
            raise RemoteAdminError("Local 'rsync' binary is not installed.")

        target = validate_lan_target(lease.host_target)
        user = validate_ssh_user(lease.ssh_user)
        port = validate_ssh_port(lease.ssh_port)

        ssh_bin = shutil.which("ssh") or "/usr/bin/ssh"
        rsh_argv: List[str] = [
            ssh_bin,
            "-p",
            str(port),
            "-o",
            "BatchMode=yes",
            *SSH_HARDENING_OPTIONS,
        ]
        if control_sock is not None:
            rsh_argv.extend(
                [
                    "-o", "ControlMaster=auto",
                    "-o", f"ControlPath={control_sock}",
                    "-o", "ControlPersist=120s",
                ]
            )
        if identity_file:
            clean_id = str(identity_file).strip()
            if clean_id.startswith("-"):
                raise RemoteAdminError(f"Invalid SSH identity_file: {identity_file!r}")
            rsh_argv.extend(["-i", clean_id, "-o", "IdentitiesOnly=yes"])

        argv: List[str] = [
            rsync_bin,
            "-s",
            "--partial",
            "-t",
        ]
        if recursive:
            argv.append("-r")
        if preserve:
            argv.extend(["-p", "-E"])
        if stream_progress:
            argv.append("--progress")
        argv.extend(["-e", shlex.join(rsh_argv), "--"])

        for src in local_sources:
            resolved = Path(src)
            if not resolved.is_absolute():
                raise RemoteAdminError(f"Local source must be an absolute Host path: {src}")
            argv.append(str(resolved))

        argv.append(f"{user}@{target}:{remote_dest}")
        return argv

    def find_active_session(
        self,
        *,
        session_id: Optional[str] = None,
        node_id: Optional[str] = None,
        now: Optional[float] = None,
    ) -> RemoteSessionLease:
        """
        Locate an active approved RemoteSessionLease by session_id, node_id,
        BASHCRAFT_TUNNEL_SESSION env var, or sole active lease.
        """
        with self._lock:
            self._expire_stale_locked(now=now)
            sid = str(session_id or "").strip() or str(os.environ.get("BASHCRAFT_TUNNEL_SESSION") or "").strip()
            if sid:
                return self._require_active_lease_locked(sid, now=now)

            active = [
                lease
                for lease in sorted(self._sessions.values(), key=lambda x: x.created_at, reverse=True)
                if lease.status == "active"
            ]
            if node_id:
                clean_nid = validate_node_id(node_id)
                matching = [l for l in active if l.node_id == clean_nid]
                if not matching:
                    raise RemoteAdminError(
                        f"No active BashCraft tunnel session for node {clean_nid!r}. "
                        "Approve and open a tunnel first (`bashcraft remote <node_id> --approve`)."
                    )
                return matching[0]

            if len(active) == 1:
                return active[0]
            if not active:
                raise RemoteAdminError(
                    "No active BashCraft tunnel session found. "
                    "Approve and open a tunnel first (`bashcraft remote <node_id> --approve`)."
                )
            ids = ", ".join(f"{l.session_id} ({l.node_id})" for l in active[:5])
            raise RemoteAdminError(
                f"Multiple active BashCraft sessions ({ids}). Specify --session <session_id> or --node <node_id>."
            )

    def _check_control_socket_alive(self, lease: RemoteSessionLease, sock: Path) -> bool:
        """Verify if an existing ControlMaster socket is live; remove stale socket files cleanly."""
        if not sock.exists():
            return False
        ssh_bin = shutil.which("ssh") or "/usr/bin/ssh"
        try:
            probe = subprocess.run(
                [
                    ssh_bin,
                    "-S", str(sock),
                    "-O", "check",
                    "--",
                    f"{lease.ssh_user}@{lease.host_target}",
                ],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if probe.returncode == 0:
                return True
        except Exception:
            pass
        # Stale/dead socket — unlink so ControlMaster=auto can establish cleanly
        try:
            if sock.exists():
                sock.unlink()
        except OSError:
            pass
        return False

    def send_file_to_node(
        self,
        session_id: str,
        local_paths: Union[str, Path, Sequence[Union[str, Path]]],
        remote_dest: Optional[str] = None,
        *,
        base_dir: Optional[Path] = None,
        default_remote_dir: Optional[str] = None,
        remote_home: Optional[str] = None,
        recursive: bool = False,
        preserve: bool = False,
        resume: bool = False,
        verify_checksum: Optional[bool] = None,
        identity_file: Optional[str] = None,
        control_sock: Optional[Path] = None,
        timeout_sec: Optional[float] = None,
        stream_progress: bool = False,
        dry_run: bool = False,
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Transfer one or more local Host files/directories to the paired node over
        the active session's existing multiplexed key-only LAN SSH connection.
        Strictly one-way (Host -> Node ONLY); Node -> Host transfers are forbidden.

        By default (`timeout_sec=None` or `<= 0`), there is NO wall-clock timeout so
        multi-gigabyte backup archives transfer uninterrupted until completion while
        OpenSSH `ServerAliveInterval=30` + `ServerAliveCountMax=3` still detect dead
        network links within ~90s. Pass `resume=True` to use resumable `rsync --partial`.
        """
        raw_list: List[Union[str, Path]]
        if isinstance(local_paths, (str, Path)):
            raw_list = [local_paths]
        else:
            raw_list = list(local_paths)
        if not raw_list:
            raise RemoteAdminError("At least one local Host file or directory must be specified.")

        eff_timeout: Optional[float] = (
            float(timeout_sec) if (timeout_sec is not None and float(timeout_sec) > 0) else None
        )

        try:
            validated_sources = [validate_local_transfer_source(p, base_dir=base_dir) for p in raw_list]
            clean_dest = validate_remote_transfer_dest(
                remote_dest,
                default_dir=default_remote_dir,
                remote_home=remote_home,
            )
        except RemoteAdminError as exc:
            self._append_audit(
                "file_transfer_blocked",
                {
                    "session_id": session_id,
                    "direction": "host_to_node",
                    "local_paths": [str(p) for p in raw_list],
                    "remote_dest": str(remote_dest or ""),
                    "reason": str(exc),
                },
            )
            raise

        # Verify active session lease BEFORE reading/measuring potentially huge files on disk
        with self._lock:
            lease = self._require_active_lease_locked(session_id, now=now)
            sock = control_sock if control_sock is not None else control_socket_path(lease.session_id)

        use_recursive = bool(recursive) or any(p.is_dir() for p in validated_sources)
        file_count, total_bytes, sha256_hex, sha256_skipped_large = _measure_local_sources(
            validated_sources,
            compute_sha256=verify_checksum,
        )

        use_rsync = bool(resume) and bool(shutil.which("rsync"))

        with self._lock:
            lease = self._require_active_lease_locked(session_id, now=now)
            scp_argv = self.build_scp_upload_argv(
                lease,
                validated_sources,
                clean_dest,
                recursive=use_recursive,
                preserve=preserve,
                identity_file=identity_file,
                control_sock=sock,
                use_legacy_scp=False,
            )
            primary_argv = (
                self.build_rsync_upload_argv(
                    lease,
                    validated_sources,
                    clean_dest,
                    recursive=use_recursive,
                    preserve=preserve,
                    identity_file=identity_file,
                    control_sock=sock,
                    stream_progress=stream_progress,
                )
                if use_rsync
                else scp_argv
            )
            if dry_run:
                self._append_audit(
                    "file_transfer_dry_run",
                    {
                        "session_id": lease.session_id,
                        "node_id": lease.node_id,
                        "host_target": lease.host_target,
                        "direction": "host_to_node",
                        "local_paths": [str(p) for p in validated_sources],
                        "remote_dest": clean_dest,
                        "recursive": use_recursive,
                        "resumable": use_rsync,
                        "timeout_sec": eff_timeout,
                        "file_count": file_count,
                        "total_bytes": total_bytes,
                        "sha256": sha256_hex,
                        "sha256_skipped_large_file": sha256_skipped_large,
                    },
                )
                return {
                    "ok": True,
                    "dry_run": True,
                    "direction": "host_to_node",
                    "session_id": lease.session_id,
                    "node_id": lease.node_id,
                    "host_target": lease.host_target,
                    "ssh_user": lease.ssh_user,
                    "local_paths": [str(p) for p in validated_sources],
                    "remote_dest": clean_dest,
                    "recursive": use_recursive,
                    "resumable": use_rsync,
                    "timeout_sec": eff_timeout,
                    "file_count": file_count,
                    "total_bytes": total_bytes,
                    "sha256": sha256_hex,
                    "sha256_skipped_large_file": sha256_skipped_large,
                    "control_socket": str(sock),
                    "argv": primary_argv,
                }

        reused_mux = self._check_control_socket_alive(lease, sock)
        if use_rsync:
            protocol = "rsync_over_ssh_mux" if reused_mux else "rsync_over_ssh"
        else:
            protocol = "sftp_over_ssh_mux" if reused_mux else "sftp_over_ssh"
        t0 = time.monotonic()
        used_argv = primary_argv

        try:
            if stream_progress:
                proc = subprocess.run(used_argv, timeout=eff_timeout, check=False)
                rc = proc.returncode
                prog_name = "rsync" if use_rsync else "scp"
                combined = "(streamed progress)" if rc == 0 else f"{prog_name} exited rc={rc}"
                # If remote node lacks rsync during streamed mode, fall back cleanly to scp
                if use_rsync and rc == 127:
                    use_rsync = False
                    used_argv = scp_argv
                    protocol = "sftp_over_ssh_mux" if reused_mux else "sftp_over_ssh"
                    proc_fb = subprocess.run(used_argv, timeout=eff_timeout, check=False)
                    rc = proc_fb.returncode
                    combined = "(streamed progress)" if rc == 0 else f"scp exited rc={rc}"
            else:
                proc = subprocess.run(used_argv, capture_output=True, text=True, timeout=eff_timeout, check=False)
                rc = proc.returncode
                out = (proc.stdout or "").strip()
                err = (proc.stderr or "").strip()
                combined = (out + ("\n" + err if err else "")).strip()
                low_err = combined.lower()

                # Automatic fallback to scp if remote node does not have rsync installed
                if use_rsync and rc != 0 and (
                    rc == 127 or ("rsync" in low_err and ("not found" in low_err or "command not found" in low_err))
                ):
                    use_rsync = False
                    used_argv = scp_argv
                    protocol = "sftp_over_ssh_mux" if reused_mux else "sftp_over_ssh"
                    proc = subprocess.run(used_argv, capture_output=True, text=True, timeout=eff_timeout, check=False)
                    rc = proc.returncode
                    out = (proc.stdout or "").strip()
                    err = (proc.stderr or "").strip()
                    combined = (out + ("\n" + err if err else "")).strip()
                    low_err = combined.lower()

                # Automatic legacy SCP (-O) fallback if target sshd has no SFTP subsystem,
                # still strictly Host -> Node and still reusing the same ControlMaster socket.
                if not use_rsync and rc != 0 and any(
                    tok in low_err for tok in ("subsystem request failed", "sftp-server", "sftp subsystem")
                ):
                    used_argv = self.build_scp_upload_argv(
                        lease,
                        validated_sources,
                        clean_dest,
                        recursive=use_recursive,
                        preserve=preserve,
                        identity_file=identity_file,
                        control_sock=sock,
                        use_legacy_scp=True,
                    )
                    proc2 = subprocess.run(used_argv, capture_output=True, text=True, timeout=eff_timeout, check=False)
                    rc = proc2.returncode
                    out2 = (proc2.stdout or "").strip()
                    err2 = (proc2.stderr or "").strip()
                    combined = (out2 + ("\n" + err2 if err2 else "")).strip()
                    protocol = "scp_legacy_over_ssh_mux" if reused_mux else "scp_legacy_over_ssh"
        except subprocess.TimeoutExpired:
            rc = 124
            combined = f"Host -> Node file transfer timed out after {eff_timeout}s"
        except OSError as exc:
            rc = 127
            combined = f"File transfer failed: {exc}"

        elapsed = round(time.monotonic() - t0, 3)

        with self._lock:
            # Keep an active live session open with a 5-minute grace window if a long
            # multi-GB backup transfer ran past the original session TTL.
            if (
                rc == 0
                and now is None
                and lease.status == "active"
                and lease.expires_at is not None
                and time.time() >= lease.expires_at - 60.0
            ):
                lease.expires_at = time.time() + 300.0

            transfer_entry = {
                "ts": round(time.time(), 3),
                "direction": "host_to_node",
                "local_paths": [str(p) for p in validated_sources],
                "remote_dest": clean_dest,
                "recursive": use_recursive,
                "resumable": use_rsync,
                "timeout_sec": eff_timeout,
                "file_count": file_count,
                "total_bytes": total_bytes,
                "sha256": sha256_hex,
                "sha256_skipped_large_file": sha256_skipped_large,
                "reused_control_master": reused_mux,
                "protocol": protocol,
                "elapsed_sec": elapsed,
                "returncode": rc,
            }
            lease.transfers.append(transfer_entry)
            self._save_sessions()
            self._append_audit(
                "file_transfer_sent" if rc == 0 else "file_transfer_failed",
                {
                    "session_id": lease.session_id,
                    "node_id": lease.node_id,
                    "host_target": lease.host_target,
                    "ssh_user": lease.ssh_user,
                    "direction": "host_to_node",
                    "local_paths": [str(p) for p in validated_sources],
                    "remote_dest": clean_dest,
                    "recursive": use_recursive,
                    "resumable": use_rsync,
                    "timeout_sec": eff_timeout,
                    "file_count": file_count,
                    "total_bytes": total_bytes,
                    "sha256": sha256_hex,
                    "sha256_skipped_large_file": sha256_skipped_large,
                    "reused_control_master": reused_mux,
                    "protocol": protocol,
                    "elapsed_sec": elapsed,
                    "returncode": rc,
                },
            )

        return {
            "ok": rc == 0,
            "direction": "host_to_node",
            "session_id": lease.session_id,
            "node_id": lease.node_id,
            "host_target": lease.host_target,
            "ssh_user": lease.ssh_user,
            "local_paths": [str(p) for p in validated_sources],
            "remote_dest": clean_dest,
            "recursive": use_recursive,
            "resumable": use_rsync,
            "timeout_sec": eff_timeout,
            "file_count": file_count,
            "total_bytes": total_bytes,
            "sha256": sha256_hex,
            "sha256_skipped_large_file": sha256_skipped_large,
            "reused_control_master": reused_mux,
            "protocol": protocol,
            "elapsed_sec": elapsed,
            "returncode": rc,
            "output": combined[:4000] if combined else ("(transferred)" if rc == 0 else f"(exit {rc})"),
            "argv": used_argv,
        }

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
