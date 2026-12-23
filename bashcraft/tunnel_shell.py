"""
BashCraft Specialized Pop-Up Remote Admin Tunnel Console.

Launched inside a standalone desktop terminal window (e.g., Ptyxis, GNOME Terminal,
Konsole, Alacritty, Kitty) when a human operator approves an ephemeral remote admin
intervention from FritShield Unity HUD or `bashcraft remote --approve`.

Capabilities inside one interactive prompt:
- Multiplexed key-only LAN SSH tunnel (ControlMaster) to the paired target node
- Strictly one-way Host -> Node file transfer over the existing SSH connection
  (`:send <local_path> [remote_dest]`, aliases `:put` / `:upload`; Node -> Host forbidden)
- Direct remote shell & remote kernel diagnostics (`:kernel`, `:services`, `:audit`,
  `:net`, `:clam`, `:sudo <cmd>`, full PTY `:shell`)
- Local Host CLI, FritShield Unity CLI (`:unity`), governed BashCraft tools (`:bc`),
  and active AI carrier (`:carrier launch` -> Antigravity / OpenCode)
- Built-in local Ollama AI Co-Pilot (`:ai <question>`) with live session context
  and human-confirmed `:run <n>` execution
- Continuous lease TTL & external HUD revocation enforcement + SHA-256 audit logging
"""

from __future__ import annotations

import glob
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .carrier import CLICarrier, CarrierType
from .remote_admin import (
    COMMON_LAN_SSH_USERS,
    DEFAULT_HIVE_SNAPSHOT,
    RemoteAdminError,
    RemoteAdminManager,
    RemoteSessionLease,
    _extract_hostname_user_prefix,
    control_socket_path,
    probe_lan_ssh_user,
    validate_no_reverse_transfer,
    validate_remote_command,
    validate_ssh_user,
)

# ANSI styling (gracefully disabled when stdout is not a TTY or NO_COLOR is set)
_USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _c(code: str, text: str) -> str:
    if not _USE_COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


KERNEL_PRESETS: Dict[str, Tuple[str, str]] = {
    "kernel": (
        "Remote kernel version, taint/security sysctls, modules & recent dmesg warnings",
        (
            "uname -a; echo '--- UPTIME ---'; uptime; "
            "echo '--- KERNEL SYSCTL ---'; "
            "sysctl -n kernel.tainted kernel.kptr_restrict kernel.dmesg_restrict kernel.randomize_va_space 2>/dev/null || true; "
            "echo '--- LOADED MODULES (top 15) ---'; lsmod 2>/dev/null | head -n 16; "
            "echo '--- RECENT DMESG WARN/ERR ---'; "
            "dmesg -T --level=err,warn 2>/dev/null | tail -n 20 || journalctl -k -p warning -n 20 --no-pager 2>/dev/null || echo '(requires sudo: run :sudo dmesg -T --level=err,warn | tail -n 30)'"
        ),
    ),
    "services": (
        "Remote failed systemd units & FritShield security daemons",
        (
            "echo '--- FAILED UNITS ---'; systemctl --failed --no-pager 2>/dev/null || true; "
            "echo '--- SECURITY UNITS ---'; "
            "for u in fritnet-client-ai.service fritshield-updater.service auditd.service ufw.service clamav-daemon.service clamav-freshclam.service ssh.service; do "
            "printf '%-30s %s\\n' \"$u\" \"$(systemctl is-active \"$u\" 2>/dev/null || true)\"; done"
        ),
    ),
    "audit": (
        "Remote kernel auditd status & recent authentication/sudo activity",
        (
            "echo '--- AUDITD ---'; systemctl is-active auditd.service 2>/dev/null || true; "
            "echo '--- RECENT AUTH / SUDO ---'; "
            "journalctl -t sudo -t sshd -n 20 --no-pager 2>/dev/null || echo '(requires sudo: run :sudo journalctl -t sshd -t sudo -n 25 --no-pager)'"
        ),
    ),
    "net": (
        "Remote LAN addresses, listening TCP/UDP sockets & firewall status",
        (
            "echo '--- INTERFACES ---'; ip -brief addr 2>/dev/null || true; "
            "echo '--- LISTENING SOCKETS ---'; ss -tuln 2>/dev/null | head -n 30; "
            "echo '--- UFW ---'; systemctl is-active ufw.service 2>/dev/null || true"
        ),
    ),
    "clam": (
        "Remote ClamAV daemon, freshclam & recent scan error diagnostics",
        (
            "echo '--- CLAM UNITS ---'; "
            "for u in clamav-daemon.service clamav-freshclam.service; do "
            "printf '%-28s %s\\n' \"$u\" \"$(systemctl is-active \"$u\" 2>/dev/null || true)\"; done; "
            "echo '--- CLAM BINARIES ---'; command -v clamdscan clamscan freshclam 2>/dev/null || true; "
            "echo '--- CLAM LOGS ---'; "
            "journalctl -u clamav-daemon.service -u clamav-freshclam.service -u fritnet-client-ai.service -n 25 --no-pager 2>/dev/null | grep -iE 'clam|virus|scan|error|fail' | tail -n 20 || true"
        ),
    ),
    "triage": (
        "Compact full-node triage snapshot (uname, load, disk, mem, failed units, FritShield)",
        (
            "uname -srm; uptime; free -h | head -n 2; df -h / | tail -n 1; "
            "echo '--- FAILED UNITS ---'; systemctl --failed --no-pager --plain 2>/dev/null | head -n 10; "
            "echo '--- FRITSHIELD ---'; "
            "systemctl is-active fritnet-client-ai.service fritshield-updater.service auditd.service ufw.service clamav-freshclam.service 2>/dev/null || true"
        ),
    ),
}

BUILTIN_COMPLETIONS: Tuple[str, ...] = (
    ":help",
    ":send ",
    ":send --resume ",
    ":put ",
    ":upload ",
    ":lcd ",
    ":lpwd",
    ":lls",
    ":shell",
    ":ssh",
    ":tty ",
    ":sudo ",
    ":kernel",
    ":services",
    ":audit",
    ":net",
    ":clam",
    ":triage",
    ":local ",
    ":unity ",
    ":bc ",
    ":bc list",
    ":carrier",
    ":carrier launch",
    ":carrier agy",
    ":carrier antigravity",
    ":carrier opencode",
    ":carrier bash",
    ":ai ",
    ":ask ",
    ":run ",
    ":user ",
    ":reconnect",
    ":status",
    ":history",
    ":revoke",
    ":exit",
    ":quit",
)

FORBIDDEN_REVERSE_DIRECTIVES = frozenset(
    {":get", ":pull", ":download", ":fetch", ":recv", ":receive"}
)

_control_socket_path = control_socket_path


def _fmt_bytes(num_bytes: int) -> str:
    size = float(max(0, int(num_bytes)))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024.0 or unit == "TiB":
            return f"{int(size)} B" if unit == "B" else f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{int(num_bytes)} B"


def _fmt_ttl(seconds: int) -> str:
    sec = max(0, int(seconds))
    m, s = divmod(sec, 60)
    return f"{m}m{s:02d}s"


class BashCraftTunnelShell:
    """Interactive specialized pop-up command prompt tunnelled into a paired LAN node."""

    def __init__(
        self,
        mgr: RemoteAdminManager,
        session_id: str,
        *,
        identity_file: Optional[str] = None,
        ollama_url: Optional[str] = None,
        ollama_model: Optional[str] = None,
        input_fn: Optional[Callable[[str], str]] = None,
        output_fn: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.mgr = mgr
        self.session_id = session_id
        self.identity_file = identity_file
        self.ollama_url = ollama_url or os.environ.get("BASHCRAFT_OLLAMA_URL", "http://127.0.0.1:11434/api/chat")
        self.ollama_model = ollama_model or os.environ.get("BASHCRAFT_OLLAMA_MODEL", "gemma4-fast")
        self._input = input_fn or input
        self._out = output_fn or print
        self.carrier = CLICarrier()
        self.control_sock = _control_socket_path(session_id)
        self.connected = False
        self.last_connect_error = ""
        self.remote_home: str = ""
        self.remote_cwd: str = ""
        self.prev_remote_cwd: str = ""
        self.local_cwd: Path = Path.home()
        self._recent_outputs: List[Dict[str, Any]] = []
        self._ai_suggestions: List[str] = []
        self._running = True

    def _short_cwd(self) -> str:
        if not self.remote_cwd:
            return "~"
        if self.remote_home and self.remote_cwd == self.remote_home:
            return "~"
        if self.remote_home and self.remote_cwd.startswith(self.remote_home + "/"):
            return "~" + self.remote_cwd[len(self.remote_home):]
        return self.remote_cwd

    @staticmethod
    def _needs_interactive_tty(cmd: str) -> bool:
        stripped = cmd.strip()
        if not stripped:
            return False
        parts = stripped.split()
        first = os.path.basename(parts[0])
        args = parts[1:]
        # Non-interactive info flags (e.g. `agy --version`, `opencode --help`)
        if args and all(a in ("-h", "--help", "-V", "--version", "version", "status", "list", "--list") for a in args):
            return False
        # Full-screen / TUI / interactive AI CLI / privilege tools
        if first in (
            "agy",
            "antigravity",
            "opencode",
            "gemini",
            "qwen",
            "claude",
            "codex",
            "sudo",
            "pkexec",
            "su",
            "ssh",
            "vim",
            "vi",
            "nvim",
            "nano",
            "emacs",
            "htop",
            "top",
            "btop",
            "less",
            "more",
            "man",
            "watch",
            "tmux",
            "screen",
            "nmtui",
            "alsamixer",
            "mc",
            "fzf",
            "sqlite3",
            "psql",
            "mysql",
            "gdb",
        ):
            return True
        # Bare shells / language REPLs (when invoked without non-interactive flags/scripts)
        if first in ("bash", "sh", "zsh", "fish", "python", "python3", "ipython", "node", "irb") and not args:
            return True
        if re.search(r"\b(journalctl|tail)\b.*\s-[A-Za-z]*f\b", stripped):
            return True
        if re.search(r"\bdmesg\b.*\s-[A-Za-z]*w\b", stripped):
            return True
        if first in ("apt", "apt-get") and args and args[0] in ("install", "upgrade", "dist-upgrade", "full-upgrade", "remove", "purge"):
            return True
        return False

    def _wrap_remote_cmd(self, clean_cmd: str, *, marker: Optional[str] = None) -> str:
        """
        Wrap a validated remote command so it has the user's standard ~/.local/bin & /snap/bin PATH,
        runs inside `self.remote_cwd` (preserving `OLDPWD` for `cd -`), and optionally reports `pwd`.
        """
        prefix_parts: List[str] = ['export PATH="$HOME/.local/bin:/usr/local/bin:/snap/bin:$PATH"']
        if self.prev_remote_cwd:
            prefix_parts.append(f"OLDPWD={shlex.quote(self.prev_remote_cwd)}")
        if self.remote_cwd:
            prefix_parts.append(f"cd -- {shlex.quote(self.remote_cwd)} 2>/dev/null || cd ~")
        prefix = "; ".join(prefix_parts) + "\n"
        if marker is None:
            return f"{prefix}{clean_cmd}"
        return (
            f"{prefix}"
            f"{clean_cmd}\n"
            f"__bc_rc=$?\n"
            f"printf '\\n{marker}%s\\n' \"$(pwd)\"\n"
            f"exit $__bc_rc"
        )

    def _extract_cwd_marker(self, raw_stdout: str, marker: str) -> str:
        """Strip the trailing CWD sentinel line from stdout and update remote_cwd."""
        idx = raw_stdout.rfind(marker)
        if idx == -1:
            return raw_stdout.rstrip()
        before = raw_stdout[:idx]
        after = raw_stdout[idx + len(marker):]
        new_cwd = after.splitlines()[0].strip() if after else ""
        if new_cwd.startswith("/"):
            if self.remote_cwd and new_cwd != self.remote_cwd:
                self.prev_remote_cwd = self.remote_cwd
            self.remote_cwd = new_cwd
            if not self.remote_home:
                self.remote_home = new_cwd
        return before.rstrip()

    def _reload_lease(self) -> Optional[RemoteSessionLease]:
        """Reload persisted session state so HUD revocations take effect immediately."""
        if self.mgr._persist_state:
            self.mgr._load_sessions()
        return self.mgr.get_session(self.session_id)

    def _require_live_lease(self) -> RemoteSessionLease:
        lease = self._reload_lease()
        if lease is None:
            raise RemoteAdminError(f"Unknown remote admin session: {self.session_id}")
        if lease.status != "active":
            raise RemoteAdminError(
                f"Session {self.session_id} is no longer active (status={lease.status})."
            )
        return lease

    def _base_ssh_argv(
        self,
        lease: RemoteSessionLease,
        *,
        interactive: bool,
        allocate_tty: bool = False,
        remote_cmd: Optional[str] = None,
    ) -> List[str]:
        base = self.mgr.build_ssh_argv(
            lease,
            interactive=interactive,
            remote_cmd=None,
            identity_file=self.identity_file,
        )
        # Insert ControlMaster multiplexing flags before the '--' target separator
        sep_idx = base.index("--")
        mux_flags = [
            "-o", "ControlMaster=auto",
            "-o", f"ControlPath={self.control_sock}",
            "-o", "ControlPersist=120s",
        ]
        if allocate_tty:
            mux_flags.insert(0, "-tt")
        argv = base[:sep_idx] + mux_flags + base[sep_idx:]
        if remote_cmd is not None:
            argv.append(remote_cmd)
        return argv

    def close_tunnel_socket(self, lease: Optional[RemoteSessionLease] = None) -> None:
        """Gracefully tear down the multiplexed SSH ControlMaster socket if open."""
        if not self.control_sock.exists():
            self.connected = False
            return
        try:
            target_lease = lease or self.mgr.get_session(self.session_id)
            ssh_bin = shutil.which("ssh") or "/usr/bin/ssh"
            if target_lease is not None:
                subprocess.run(
                    [
                        ssh_bin,
                        "-S", str(self.control_sock),
                        "-O", "exit",
                        "--",
                        f"{target_lease.ssh_user}@{target_lease.host_target}",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
        except Exception:
            pass
        try:
            if self.control_sock.exists():
                self.control_sock.unlink()
        except OSError:
            pass
        self.connected = False

    def connect_tunnel(self) -> bool:
        """Establish or verify the multiplexed key-only LAN SSH tunnel."""
        lease = self._require_live_lease()
        argv = self._base_ssh_argv(
            lease,
            interactive=False,
            allocate_tty=False,
            remote_cmd="uname -n && uname -sr && pwd",
        )
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=12, check=False)
            if proc.returncode == 0:
                self.connected = True
                self.last_connect_error = ""
                lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
                if lines and lines[-1].startswith("/"):
                    self.remote_home = lines[-1]
                    if not self.remote_cwd:
                        self.remote_cwd = self.remote_home
                    info_lines = lines[:-1] or lines
                else:
                    info_lines = lines
                info = " | ".join(info_lines)
                with self.mgr._lock:
                    if not any(
                        isinstance(c, dict) and c.get("returncode") == 0 for c in lease.commands_run
                    ):
                        lease.commands_run.append(
                            {
                                "ts": round(time.time(), 3),
                                "command": ":connect_probe",
                                "returncode": 0,
                                "output_preview": info[:240],
                            }
                        )
                        self.mgr._save_sessions()
                self._out(_c("1;32", f"[TUNNEL ONLINE] Connected to {lease.ssh_user}@{lease.host_target}:{lease.ssh_port} ({info})"))
                self._record_context("connect_probe", 0, info)
                return True
            err = (proc.stderr or proc.stdout or f"ssh exited rc={proc.returncode}").strip()
            if "permission denied" in err.lower():
                alt_candidates: List[str] = []
                node_ctx = self._read_node_hive_context(lease.node_id)
                sec_ctx = node_ctx.get("security_telemetry") if isinstance(node_ctx.get("security_telemetry"), dict) else {}
                for raw_c in (
                    node_ctx.get("ssh_user"),
                    sec_ctx.get("ssh_user"),
                    _extract_hostname_user_prefix(lease.node_id),
                    *COMMON_LAN_SSH_USERS,
                ):
                    c_str = str(raw_c or "").strip()
                    if c_str and c_str != lease.ssh_user and c_str not in alt_candidates:
                        alt_candidates.append(c_str)
                recovered_user = probe_lan_ssh_user(
                    lease.host_target,
                    alt_candidates,
                    ssh_port=lease.ssh_port,
                    identity_file=self.identity_file,
                )
                if recovered_user and recovered_user != lease.ssh_user:
                    old_user = lease.ssh_user
                    with self.mgr._lock:
                        lease.ssh_user = recovered_user
                        self.mgr._save_sessions()
                        self.mgr._append_audit(
                            "session_user_auto_discovered",
                            {
                                "session_id": lease.session_id,
                                "node_id": lease.node_id,
                                "old_user": old_user,
                                "new_user": recovered_user,
                            },
                        )
                    self._out(
                        _c(
                            "1;36",
                            f"[*] Auto-detected authorized SSH user '{recovered_user}' on {lease.host_target} "
                            f"(replacing '{old_user}'); retrying handshake...",
                        )
                    )
                    return self.connect_tunnel()
            self.connected = False
            self.last_connect_error = err
            self._out(_c("1;33", f"[TUNNEL STANDBY] SSH handshake failed for {lease.ssh_user}@{lease.host_target}:{lease.ssh_port}:"))
            self._out(f"  {err}")
            self._out(_c("0;36", "  Tips: try `:user <remote_username>` (e.g. `:user aaron`), `:reconnect`, or `:local ssh-copy-id <user>@<ip>`."))
            return False
        except subprocess.TimeoutExpired:
            self.connected = False
            self.last_connect_error = "SSH connection timed out (12s)"
            self._out(_c("1;31", f"[TUNNEL TIMEOUT] {lease.host_target}:{lease.ssh_port} did not respond within 12s."))
            return False
        except OSError as exc:
            self.connected = False
            self.last_connect_error = str(exc)
            self._out(_c("1;31", f"[TUNNEL ERROR] {exc}"))
            return False

    def _record_context(self, cmd: str, rc: int, output: str, *, scope: str = "remote") -> None:
        self._recent_outputs.append(
            {
                "ts": round(time.time(), 1),
                "scope": scope,
                "command": cmd,
                "returncode": rc,
                "output": (output or "")[:1200],
            }
        )
        if len(self._recent_outputs) > 10:
            self._recent_outputs = self._recent_outputs[-10:]

    def _print_banner(self, lease: RemoteSessionLease) -> None:
        line = "=" * 78
        self._out(_c("1;36", line))
        self._out(_c("1;32", "  BASHCRAFT SPECIALIZED REMOTE ADMIN TUNNEL  (Ephemeral | Key-Only LAN SSH)"))
        self._out(_c("1;36", line))
        self._out(f"  Session : {_c('1;37', lease.session_id)}    TTL Remaining: {_c('1;33', _fmt_ttl(lease.remaining_seconds()))}")
        self._out(f"  Target  : {_c('1;36', f'{lease.ssh_user}@{lease.host_target}:{lease.ssh_port}')}  (node: {lease.node_id})")
        self._out(f"  Reason  : {lease.reason}")
        self._out(f"  Carrier : {self.carrier.active_carrier.value.upper()}    Audit Ledger: {self.mgr.audit_ledger_path}")
        self._out(_c("0;90", "-" * 78))
        self._out("  Remote  : <any command> | :shell (full PTY) | :sudo <cmd> | :kernel :services :audit :net :clam :triage")
        self._out("  Transfer: :send <local> [remote] (Host -> Node ONLY via this SSH tunnel; Node -> Host blocked)")
        self._out("  Local   : :local <cmd>  | :lcd/:lls/:lpwd   | :unity <cmd>| :bc [tool] | :carrier [launch|agy|opencode]")
        self._out("  Co-Pilot: :ai <question>| :run <n>          | :user <usr> | :status :history :revoke :help :exit")
        self._out(_c("1;36", line))

    def _print_help(self) -> None:
        self._out(
            "\n".join(
                [
                    _c("1;36", "=== BashCraft Remote Tunnel Commands ==="),
                    "  Remote execution (runs on the paired target node over key-only LAN SSH):",
                    "    <command>           Run any remote command (audited to SHA-256 ledger)",
                    "    :shell / :ssh       Drop into a full interactive remote PTY shell (type 'exit' to return)",
                    "    :sudo <cmd>         Run a privileged remote kernel/system command with interactive PTY",
                    "    :kernel             Inspect remote kernel (uname, sysctl, lsmod, dmesg warnings)",
                    "    :services           Inspect remote failed units & FritShield security services",
                    "    :audit              Inspect remote auditd & recent auth/sudo events",
                    "    :net                Inspect remote interfaces, listening sockets & UFW",
                    "    :clam               Inspect remote ClamAV daemon, freshclam & scan errors",
                    "    :triage             Run compact remote health snapshot (also feeds :ai context)",
                    "",
                    "  One-way Host -> Node file transfer (reuses this existing SSH ControlMaster tunnel; no wall-clock timeout):",
                    "    :send [-r] [-p] [--resume] <local_path> [remote_dest]  Send Host file/folder/backup to node",
                    "    :put / :upload      Aliases for :send (strictly Host -> Node ONLY; :get/:pull/:download are blocked)",
                    "    :lcd [path]         Change local Host working directory for :send / :local",
                    "    :lpwd / :lls [path] Print or list local Host working directory",
                    "",
                    "  Local Host CLI & AI Carrier (invokes local tools without leaving this window):",
                    "    :local <cmd> / !<c> Run a local CLI command on the Host (pull-only + one-way guardrails enforced)",
                    "    :unity <cmd>        Run a FritShield Unity CLI command locally (e.g. :unity fleet status)",
                    "    :bc [list|<tool>]   List or execute local governed BashCraft IT tools",
                    "    :carrier [name|launch] Inspect/switch carrier (primary: agy/antigravity, fallback: opencode) or launch locally",
                    "",
                    "  Interactive AI Co-Pilot & Session Controls:",
                    "    :ai <question>      Ask local Ollama (gemma4-fast) with live tunnel + node context",
                    "    :run <n>            Execute numbered suggestion #<n> from the last :ai response",
                    "    :user <username>    Switch remote SSH username for this lease and reconnect",
                    "    :reconnect          Re-establish the multiplexed SSH tunnel",
                    "    :status             Show lease TTL, tunnel status, transfer policy & audited counts",
                    "    :history            Show commands & Host -> Node transfers executed in this session",
                    "    :revoke             Immediately revoke lease, close tunnel, and exit",
                    "    :exit / :quit       Cleanly close lease, tear down tunnel, and exit",
                ]
            )
        )

    def _run_remote_cmd(self, cmd: str, *, tty: bool = False) -> int:
        lease = self._require_live_lease()
        clean_cmd = validate_remote_command(cmd)
        use_tty = tty or self._needs_interactive_tty(clean_cmd)
        marker = None if use_tty else f"__BC_CWD_{secrets.token_hex(6)}__"
        wrapped_cmd = self._wrap_remote_cmd(clean_cmd, marker=marker)
        argv = self._base_ssh_argv(
            lease,
            interactive=use_tty,
            allocate_tty=use_tty,
            remote_cmd=wrapped_cmd,
        )
        if use_tty:
            try:
                proc = subprocess.run(argv, check=False)
                rc = proc.returncode
                preview = "(interactive PTY command)"
                if rc == 0:
                    self.connected = True
                elif rc == 255:
                    self.close_tunnel_socket(lease)
            except OSError as exc:
                rc = 127
                preview = f"SSH execution failed: {exc}"
                self._out(_c("1;31", preview))
        else:
            try:
                proc = subprocess.run(argv, capture_output=True, text=True, timeout=45, check=False)
                rc = proc.returncode
                raw_out = proc.stdout or ""
                out = self._extract_cwd_marker(raw_out, marker) if marker else raw_out.rstrip()
                err = (proc.stderr or "").rstrip()
                if out:
                    self._out(out)
                if err:
                    self._out(_c("0;33", err))
                if not out and not err and rc != 0:
                    self._out(_c("0;90", f"(exit {rc})"))
                preview = (out + ("\n" + err if err else "")).strip() or f"(cwd={self._short_cwd()}, exit={rc})"
                if rc == 0:
                    self.connected = True
                elif rc == 255:
                    # Clean up potentially wedged ControlMaster socket after Wi-Fi drop
                    self.close_tunnel_socket(lease)
            except subprocess.TimeoutExpired:
                rc = 124
                preview = "Remote command timed out after 45s (tip: prefix with `:tty <cmd>` or use `:shell` for interactive programs)."
                self._out(_c("1;31", preview))
            except OSError as exc:
                rc = 127
                preview = f"SSH execution failed: {exc}"
                self._out(_c("1;31", preview))

        with self.mgr._lock:
            lease.commands_run.append(
                {
                    "ts": round(time.time(), 3),
                    "command": clean_cmd,
                    "returncode": rc,
                    "output_preview": preview[:500],
                }
            )
            self.mgr._save_sessions()
            self.mgr._append_audit(
                "tunnel_command_executed",
                {
                    "session_id": lease.session_id,
                    "node_id": lease.node_id,
                    "host_target": lease.host_target,
                    "command": clean_cmd,
                    "tty": use_tty,
                    "returncode": rc,
                },
            )
        self._record_context(clean_cmd, rc, preview, scope="remote")
        return rc

    def _run_interactive_pty_shell(self) -> int:
        lease = self._require_live_lease()
        start_cmd = (
            f"cd -- {shlex.quote(self.remote_cwd)} 2>/dev/null || cd ~; exec \"${{SHELL:-/bin/bash}}\" -l"
            if self.remote_cwd
            else None
        )
        argv = self._base_ssh_argv(lease, interactive=True, allocate_tty=True, remote_cmd=start_cmd)
        self._out(_c("1;36", f"[*] Entering full interactive PTY shell on {lease.ssh_user}@{lease.host_target}:{self._short_cwd()} (type 'exit' to return to BashCraft Tunnel)..."))
        self.mgr._append_audit(
            "tunnel_pty_shell_entered",
            {"session_id": lease.session_id, "node_id": lease.node_id, "host_target": lease.host_target},
        )
        try:
            proc = subprocess.run(argv, check=False)
            rc = proc.returncode
        except OSError as exc:
            self._out(_c("1;31", f"Failed to start interactive SSH shell: {exc}"))
            rc = 127
        self._out(_c("0;36", f"[*] Returned to BashCraft Tunnel console (remote shell rc={rc})."))
        return rc

    def _send_file_to_node(self, raw_args: str) -> int:
        """Send one or more local Host files/folders to the node over the existing SSH tunnel (Host -> Node ONLY)."""
        lease = self._require_live_lease()
        text = str(raw_args or "").strip()
        if not text:
            self._out(
                "\n".join(
                    [
                        "Usage: :send [-r] [-p] [--resume] [--checksum] [--timeout SEC] <local_path> [remote_dest]   (aliases: :put, :upload)",
                        "  Strictly one-way Host -> Node file transfer over this existing multiplexed SSH tunnel.",
                        "  No wall-clock timeout by default — multi-GB backup archives run until completion.",
                        "  Pass --resume to use resumable rsync (--partial) for large backup files.",
                        "  Node -> Host downloads/pulls are forbidden.",
                        f"  Local CWD  : {self.local_cwd}",
                        f"  Remote CWD : {self.remote_cwd or '~'}  (default destination when remote_dest is omitted)",
                        "  Examples   :",
                        "    :send ~/Downloads/fritshield-node.deb",
                        "    :send --resume ~/Backups/archive-40gb.zip ~/backups/",
                        "    :send -r --resume ./bundle ~/incoming/",
                    ]
                )
            )
            return 0

        try:
            tokens = shlex.split(text)
        except ValueError as exc:
            self._out(_c("1;31", f"[ERROR] Could not parse arguments: {exc}"))
            return 2

        recursive = False
        preserve = False
        resume = False
        verify_checksum: Optional[bool] = None
        timeout_sec: Optional[float] = None
        positionals: List[str] = []
        after_dd = False
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if after_dd:
                positionals.append(tok)
                idx += 1
                continue
            if tok == "--":
                after_dd = True
                idx += 1
                continue
            if tok in ("-r", "--recursive"):
                recursive = True
                idx += 1
                continue
            if tok in ("-p", "--preserve"):
                preserve = True
                idx += 1
                continue
            if tok in ("--resume", "--partial"):
                resume = True
                idx += 1
                continue
            if tok == "--checksum":
                verify_checksum = True
                idx += 1
                continue
            if tok == "--no-checksum":
                verify_checksum = False
                idx += 1
                continue
            if tok == "--timeout" and idx + 1 < len(tokens):
                try:
                    val = float(tokens[idx + 1])
                    timeout_sec = val if val > 0 else None
                except ValueError:
                    self._out(_c("1;31", f"[ERROR] Invalid --timeout value: {tokens[idx + 1]!r}"))
                    return 2
                idx += 2
                continue
            if tok.startswith("--timeout="):
                raw_val = tok.split("=", 1)[1]
                try:
                    val = float(raw_val)
                    timeout_sec = val if val > 0 else None
                except ValueError:
                    self._out(_c("1;31", f"[ERROR] Invalid --timeout value: {raw_val!r}"))
                    return 2
                idx += 1
                continue
            if tok.startswith("-"):
                self._out(
                    _c(
                        "1;31",
                        f"[BLOCKED] Unsupported :send option {tok!r}. "
                        "Allowed flags: -r, -p, --resume, --checksum, --no-checksum, --timeout SEC",
                    )
                )
                return 2
            positionals.append(tok)
            idx += 1

        if not positionals:
            self._out("Usage: :send [-r] [-p] [--resume] [--checksum] [--timeout SEC] <local_path> [remote_dest]")
            return 2

        if len(positionals) == 1:
            raw_sources = [positionals[0]]
            remote_dest: Optional[str] = None
        elif len(positionals) == 2:
            raw_sources = [positionals[0]]
            remote_dest = positionals[1]
        else:
            raw_sources = positionals[:-1]
            remote_dest = positionals[-1]

        # Expand local shell globs (e.g. `:send ~/Downloads/*.deb /tmp/`) relative to local_cwd
        expanded_sources: List[str] = []
        for spec in raw_sources:
            exp = os.path.expanduser(spec)
            cand = Path(exp) if os.path.isabs(exp) else (self.local_cwd / exp)
            if not cand.exists() and any(ch in spec for ch in ("*", "?", "[")):
                matches = sorted(glob.glob(str(cand)))
                if matches:
                    expanded_sources.extend(matches)
                    continue
            expanded_sources.append(spec)

        dest_preview = remote_dest or self.remote_cwd or "~"
        transport_note = "existing SSH ControlMaster tunnel" if self.connected else "key-only LAN SSH tunnel"
        mode_note = " [resumable rsync]" if resume else ""
        self._out(
            _c(
                "1;36",
                f"[*] Sending Host -> Node{mode_note} ({len(expanded_sources)} item(s)) -> "
                f"{lease.ssh_user}@{lease.host_target}:{dest_preview} via {transport_note}...",
            )
        )

        use_stream = (self._out is print) and sys.stdout.isatty()
        try:
            res = self.mgr.send_file_to_node(
                lease.session_id,
                expanded_sources,
                remote_dest,
                base_dir=self.local_cwd,
                default_remote_dir=self.remote_cwd or ".",
                remote_home=self.remote_home or None,
                recursive=recursive,
                preserve=preserve,
                resume=resume,
                verify_checksum=verify_checksum,
                identity_file=self.identity_file,
                control_sock=self.control_sock,
                timeout_sec=timeout_sec,
                stream_progress=use_stream,
            )
        except RemoteAdminError as exc:
            self._out(_c("1;31", f"[BLOCKED] {exc}"))
            return 2

        rc = int(res.get("returncode", 1))
        if res.get("ok"):
            self.connected = True
            sha = res.get("sha256")
            if sha:
                sha_part = f" | SHA-256: {sha[:16]}..."
            elif res.get("sha256_skipped_large_file"):
                sha_part = " | SHA-256: single-pass (>512 MiB)"
            else:
                sha_part = ""
            proto = str(res.get("protocol") or "ssh")
            mux_label = f"{proto} (reused SSH ControlMaster)" if res.get("reused_control_master") else proto
            src_summary = ", ".join(Path(p).name for p in res.get("local_paths") or [])
            summary = (
                f"[SENT Host -> Node] {src_summary} -> {lease.ssh_user}@{lease.host_target}:{res['remote_dest']}\n"
                f"  Files: {res['file_count']} | Size: {_fmt_bytes(res['total_bytes'])}{sha_part} | "
                f"Time: {res['elapsed_sec']}s | Transport: {mux_label}"
            )
            self._out(_c("1;32", summary))
            self._record_context(f":send {text}", 0, summary, scope="transfer")
            return 0

        if rc == 255:
            self.close_tunnel_socket(lease)
        err_out = str(res.get("output") or f"scp exited rc={rc}")
        self._out(_c("1;31", f"[TRANSFER FAILED (rc={rc})] {err_out}"))
        self._record_context(f":send {text}", rc, err_out, scope="transfer")
        return rc

    def _run_local_cmd(self, cmd: str) -> int:
        lease = self._require_live_lease()
        try:
            clean_cmd = validate_no_reverse_transfer(cmd, host_target=lease.host_target)
        except RemoteAdminError as exc:
            self.mgr._append_audit(
                "tunnel_transfer_blocked",
                {
                    "session_id": lease.session_id,
                    "node_id": lease.node_id,
                    "host_target": lease.host_target,
                    "command": str(cmd)[:300],
                    "reason": str(exc),
                },
            )
            raise
        self.mgr._append_audit(
            "tunnel_local_cli_executed",
            {"session_id": lease.session_id, "node_id": lease.node_id, "command": clean_cmd},
        )
        # Handle `:local cd <path>` cleanly so local navigation persists too
        if clean_cmd == "cd" or clean_cmd.startswith("cd "):
            target = clean_cmd[2:].strip() or str(Path.home())
            expanded = Path(os.path.expanduser(target))
            dest = expanded if expanded.is_absolute() else (self.local_cwd / expanded)
            dest = dest.resolve()
            if dest.is_dir():
                self.local_cwd = dest
                self._out(_c("0;36", f"[local cwd] {self.local_cwd}"))
                return 0
            self._out(_c("1;31", f"[local cd] Not a directory: {dest}"))
            return 1
        env = dict(os.environ)
        env["BASHCRAFT_TUNNEL_SESSION"] = lease.session_id
        env["BASHCRAFT_TUNNEL_NODE"] = lease.node_id
        env["BASHCRAFT_TUNNEL_TARGET"] = f"{lease.ssh_user}@{lease.host_target}"
        env["BASHCRAFT_TUNNEL_HOST"] = lease.host_target
        env["BASHCRAFT_TUNNEL_USER"] = lease.ssh_user
        env["BASHCRAFT_TUNNEL_REMOTE_CWD"] = self.remote_cwd or "~"
        try:
            proc = subprocess.run(["/bin/bash", "-c", clean_cmd], cwd=str(self.local_cwd), env=env, check=False)
            rc = proc.returncode
        except OSError as exc:
            self._out(_c("1;31", f"Local CLI failed: {exc}"))
            rc = 127
        self._record_context(f":local {clean_cmd}", rc, f"(local exit {rc})", scope="local")
        return rc

    def _run_unity_cli(self, cmd: str) -> int:
        lease = self._require_live_lease()
        clean_cmd = str(cmd or "").strip()
        if not clean_cmd:
            self._out("Usage: :unity <command>  (e.g. :unity fleet status | :unity doctor | :unity audit tail 10)")
            return 0
        for extra in ("/opt/sentinel-healer", str(Path.home() / "sentinel-stack")):
            if os.path.isdir(extra) and extra not in sys.path:
                sys.path.append(extra)
        try:
            from fritshield_unity.hud_server import UnityRuntime

            rt = UnityRuntime(role="host", sandbox_mode=False)
            res = rt.cli_engine.execute(clean_cmd)
            if res.get("reply"):
                self._out(_c("1;36", str(res["reply"])))
            if res.get("output"):
                self._out(str(res["output"]))
            if res.get("approval"):
                apr = res["approval"]
                self._out(_c("1;33", f"[APPROVAL] {apr.get('title')} — {apr.get('command_preview')} (approve in Unity HUD)"))
            rc = 0 if res.get("ok", True) else 1
            self._record_context(f":unity {clean_cmd}", rc, str(res.get("output") or res.get("reply") or ""), scope="unity")
            self.mgr._append_audit(
                "tunnel_unity_cli",
                {"session_id": lease.session_id, "command": clean_cmd, "ok": bool(res.get("ok", True))},
            )
            return rc
        except Exception as exc:
            self._out(_c("1;31", f"Unity CLI unavailable: {exc}"))
            return 1

    def _run_bashcraft_tool(self, arg: str) -> int:
        lease = self._require_live_lease()
        for extra in ("/opt/sentinel-healer", str(Path.home() / "sentinel-stack")):
            if os.path.isdir(extra) and extra not in sys.path:
                sys.path.append(extra)
        try:
            from sentinel_modules.bashcraft import execute_bashcraft_tool, list_bashcraft_tools
        except ImportError as exc:
            self._out(_c("1;31", f"Governed BashCraft toolset unavailable: {exc}"))
            return 1
        tid = arg.strip() or "list"
        if tid == "list":
            tools = list_bashcraft_tools()
            self._out(_c("1;36", f"Governed Local BashCraft Tools ({len(tools)}):"))
            for t in tools:
                self._out(f"  {t['id']:<26} [{t['category']:<9} | {t['risk']:<10}] {t['desc']}")
            return 0
        res = execute_bashcraft_tool(tid, reason=f"Tunnel console ({lease.session_id})", allow_privileged=False)
        if res.get("approval_required"):
            self._out(_c("1;33", f"[APPROVAL REQUIRED] Tool '{tid}' is privileged — trigger it via Unity HUD or `:local pkexec ...`."))
            return 2
        if res.get("output"):
            self._out(str(res["output"]))
        elif res.get("error"):
            self._out(_c("1;31", str(res["error"])))
        rc = int(res.get("returncode", 0 if res.get("ok") else 1))
        self._record_context(f":bc {tid}", rc, str(res.get("output") or res.get("error") or ""), scope="bashcraft")
        return rc

    def _handle_carrier(self, arg: str) -> int:
        lease = self._require_live_lease()
        tok = arg.strip().lower()
        if not tok or tok == "status":
            self._out(_c("1;36", f"Active BashCraft Carrier: {self.carrier.active_carrier.value.upper()}"))
            for name, info in self.carrier.list_carriers().items():
                mark = "[ACTIVE]" if info["active"] else ("[INSTALLED]" if info["available"] else "[NOT FOUND]")
                self._out(f"  {name:<12} {mark:<14} path={info['path'] or 'n/a'}")
            return 0
        if tok == "launch":
            info = self.carrier.list_carriers().get(self.carrier.active_carrier.value) or {}
            bin_path = info.get("path")
            if not bin_path:
                self._out(_c("1;31", f"Carrier binary for '{self.carrier.active_carrier.value}' not found."))
                return 1
            env = dict(os.environ)
            env["BASHCRAFT_TUNNEL_SESSION"] = lease.session_id
            env["BASHCRAFT_TUNNEL_NODE"] = lease.node_id
            env["BASHCRAFT_TUNNEL_TARGET"] = f"{lease.ssh_user}@{lease.host_target}"
            self._out(_c("1;36", f"[*] Launching local interactive carrier '{self.carrier.active_carrier.value}' ({bin_path})..."))
            self._out(_c("0;90", f"    Exported BASHCRAFT_TUNNEL_NODE={lease.node_id} BASHCRAFT_TUNNEL_TARGET={lease.ssh_user}@{lease.host_target}"))
            self.mgr._append_audit(
                "tunnel_carrier_launched",
                {"session_id": lease.session_id, "carrier": self.carrier.active_carrier.value},
            )
            proc = subprocess.run([str(bin_path)], env=env, check=False)
            self._out(_c("0;36", f"[*] Returned to BashCraft Tunnel console (carrier rc={proc.returncode})."))
            return proc.returncode
        if tok == "agy":
            tok = "antigravity"
        try:
            chosen = CarrierType(tok)
        except ValueError:
            self._out("Usage: :carrier [status|agy|antigravity|opencode|bash|launch]")
            return 1
        if self.carrier.set_carrier(chosen):
            self._out(_c("1;32", f"[OK] Active BashCraft carrier switched to {chosen.value.upper()}."))
            return 0
        self._out(_c("1;31", f"Carrier '{chosen.value}' is not installed on this machine."))
        return 1

    def _read_node_hive_context(self, node_id: str) -> Dict[str, Any]:
        snap_path = self.mgr.hive_snapshot_path or DEFAULT_HIVE_SNAPSHOT
        if not snap_path.is_file():
            return {}
        try:
            snap = json.loads(snap_path.read_text(encoding="utf-8"))
            for item in snap.get("connected_nodes") or []:
                if isinstance(item, dict) and str(item.get("node_id") or "") == node_id:
                    return {
                        "posture": item.get("posture"),
                        "attestation_score": item.get("attestation_score"),
                        "software_version": item.get("software_version"),
                        "service_health": item.get("service_health"),
                        "security_telemetry": {
                            k: (item.get("security_telemetry") or {}).get(k)
                            for k in ("last_clam_status", "exposed_ports_count", "auth_failures_5m", "containment_active")
                        },
                        "ai_report": item.get("ai_report"),
                    }
        except Exception:
            pass
        return {}

    def _ask_ai_copilot(self, question: str) -> int:
        lease = self._require_live_lease()
        q = question.strip() or "Analyze the current node state and suggest concrete next diagnostic steps."
        node_ctx = self._read_node_hive_context(lease.node_id)
        sys_prompt = (
            "You are the BashCraft Remote Admin Tunnel AI Co-Pilot helping a human Linux sysadmin inside an "
            "ephemeral key-only LAN SSH tunnel. Be concise, accurate, and security-conscious. "
            "Never suggest git push, release scripts, destructive wipes (rm -rf /, mkfs, dd), or Node -> Host file "
            "downloads/pulls (only one-way Host -> Node transfer via `:send <local_path> [remote_dest]` is permitted). "
            "Respond ONLY as valid JSON: "
            '{"analysis":"<2-4 sentences>","suggested_commands":["<cmd1>","<cmd2>","<cmd3>"]}. '
            "Commands may be remote Linux commands, `:send <local_path> [remote_dest]` for Host -> Node uploads, "
            "`:sudo <cmd>` for privileged kernel/service commands, `:kernel`/`:services`/`:audit`/`:net`/`:clam`, "
            "or `:unity <cmd>` / `:bc <tool>` for local Host checks."
        )
        user_ctx = json.dumps(
            {
                "node_id": lease.node_id,
                "target": f"{lease.ssh_user}@{lease.host_target}:{lease.ssh_port}",
                "connected": self.connected,
                "last_connect_error": self.last_connect_error,
                "hive_telemetry": node_ctx,
                "recent_tunnel_outputs": self._recent_outputs[-5:],
                "question": q,
            }
        )

        analysis = ""
        suggestions: List[str] = []
        used_provider = "deterministic_fallback"

        if self.ollama_url.startswith(("http://127.0.0.1:", "http://localhost:")):
            payload = {
                "model": self.ollama_model,
                "stream": False,
                "format": "json",
                "messages": [
                    {"role": "system", "content": sys_prompt},
                    {"role": "user", "content": user_ctx},
                ],
                "options": {"temperature": 0.15, "num_predict": 512},
            }
            req = urllib.request.Request(
                self.ollama_url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=20) as resp:
                    body = json.loads(resp.read(131072).decode("utf-8"))
                content = ((body.get("message") or {}).get("content") or "").strip()
                parsed = json.loads(content)
                if isinstance(parsed, dict):
                    analysis = str(parsed.get("analysis") or "").strip()
                    raw_sugs = parsed.get("suggested_commands") or []
                    if isinstance(raw_sugs, list):
                        for item in raw_sugs[:5]:
                            s = str(item).strip()
                            if s:
                                suggestions.append(s)
                    used_provider = f"ollama:{self.ollama_model}"
            except Exception:
                pass

        if not analysis:
            # Smart deterministic fallback using live node context
            sec = node_ctx.get("security_telemetry") or {}
            if not self.connected:
                analysis = (
                    f"SSH tunnel to {lease.ssh_user}@{lease.host_target} is not yet connected"
                    f"{f' ({self.last_connect_error})' if self.last_connect_error else ''}. "
                    "Verify the remote username (e.g. `:user aaron`) and ensure your Host SSH public key is authorized on the node."
                )
                suggestions = [":reconnect", ":local ssh-add -l", f":unity fleet query {lease.node_id}"]
            elif str(sec.get("last_clam_status") or "").lower() == "error":
                analysis = (
                    f"Node {lease.node_id} reports healthy posture ({node_ctx.get('posture', 'NORMAL')}) "
                    "but `last_clam_status=error`. Inspect remote ClamAV daemon/freshclam logs and scanner permissions."
                )
                suggestions = [":clam", ":services", ":sudo journalctl -u fritnet-client-ai.service -n 30 --no-pager"]
            else:
                analysis = (
                    f"Node {lease.node_id} is reachable over the key-only LAN tunnel. "
                    "Start with a live triage or kernel/service probe, then inspect any warnings with `:sudo` or `:shell`."
                )
                suggestions = [":triage", ":kernel", ":services"]

        self._ai_suggestions = suggestions
        self._out(_c("1;35", f"\n[AI Co-Pilot | {used_provider}]"))
        self._out(analysis)
        if suggestions:
            self._out(_c("1;36", "Suggested Next Commands (type `:run <n>` to execute):"))
            for idx, cmd_s in enumerate(suggestions, start=1):
                self._out(f"  [{idx}] {cmd_s}")
        self._out("")
        return 0

    def handle_line(self, raw_line: str) -> bool:
        """Process one interactive line. Returns False when the shell should exit."""
        line = str(raw_line or "").strip()
        if not line:
            return True

        # Always verify the lease is still active (not expired or revoked in HUD)
        try:
            lease = self._require_live_lease()
        except RemoteAdminError as exc:
            self._out(_c("1;31", f"\n[SESSION ENDED] {exc}"))
            self.close_tunnel_socket()
            return False

        if line in ("?", ":help", "help"):
            self._print_help()
            return True

        if line in (":exit", ":quit", "exit", "quit"):
            self.close_tunnel_socket(lease)
            self.mgr.close_session(lease.session_id)
            self._out(_c("1;32", f"[OK] Closed remote admin session {lease.session_id} and tore down SSH tunnel."))
            return False

        if line == ":revoke":
            self.close_tunnel_socket(lease)
            self.mgr.revoke_session(lease.session_id, revoked_by="tunnel_operator", reason="Revoked inside tunnel console")
            self._out(_c("1;33", f"[REVOKED] Session {lease.session_id} revoked and SSH tunnel terminated."))
            return False

        if line in ("clear", "cls", ":clear"):
            if _USE_COLOR:
                sys.stdout.write("\033[2J\033[H")
                sys.stdout.flush()
            return True

        if line == ":status":
            self._out(
                "\n".join(
                    [
                        _c("1;36", f"Session {lease.session_id} [{lease.status.upper()}]"),
                        f"  Node        : {lease.node_id}",
                        f"  Target      : {lease.ssh_user}@{lease.host_target}:{lease.ssh_port}",
                        f"  Remote CWD  : {self.remote_cwd or '~'}",
                        f"  Local CWD   : {self.local_cwd}",
                        f"  Tunnel      : {'CONNECTED (ControlMaster)' if self.connected else 'STANDBY / DISCONNECTED'}",
                        "  Transfer    : Host -> Node ONLY (one-way via :send; Node -> Host blocked)",
                        f"  TTL Left    : {_fmt_ttl(lease.remaining_seconds())} (of {lease.ttl_minutes}m)",
                        f"  Commands Run: {len(lease.commands_run)}  |  Transfers Sent: {len(lease.transfers)}",
                        f"  Carrier     : {self.carrier.active_carrier.value}",
                    ]
                )
            )
            return True

        if line == ":history":
            if not lease.commands_run and not lease.transfers:
                self._out("(no remote commands or Host -> Node transfers executed in this session yet)")
            else:
                if lease.commands_run:
                    self._out(_c("1;36", "Remote Commands:"))
                    for idx, entry in enumerate(lease.commands_run, start=1):
                        self._out(f"  {idx:2d}. [rc={entry.get('returncode')}] {entry.get('command')}")
                if lease.transfers:
                    self._out(_c("1;32", "Host -> Node File Transfers:"))
                    for idx, tr in enumerate(lease.transfers, start=1):
                        srcs = ", ".join(Path(p).name for p in (tr.get("local_paths") or []))
                        sha = str(tr.get("sha256") or "")
                        sha_s = f" sha256={sha[:12]}" if sha else ""
                        self._out(
                            f"  {idx:2d}. [rc={tr.get('returncode')}] {srcs} -> {tr.get('remote_dest')} "
                            f"({_fmt_bytes(int(tr.get('total_bytes') or 0))}{sha_s})"
                        )
            return True

        # Strictly block Node -> Host download/pull directives
        first_tok = line.split()[0].lower()
        if first_tok in FORBIDDEN_REVERSE_DIRECTIVES:
            self.mgr._append_audit(
                "tunnel_transfer_blocked",
                {
                    "session_id": lease.session_id,
                    "node_id": lease.node_id,
                    "host_target": lease.host_target,
                    "directive": first_tok,
                    "raw_line": line[:300],
                    "reason": "Node -> Host file transfer forbidden by one-way policy",
                },
            )
            self._out(
                _c(
                    "1;31",
                    f"[BLOCKED] Strictly one-way policy: '{first_tok}' is forbidden. "
                    "BashCraft Tunnel permits Host -> Node file transfers (`:send <local_path> [remote_dest]`) only; "
                    "Node -> Host transfers are prohibited.",
                )
            )
            return True

        if first_tok in (":send", ":put", ":upload"):
            arg_str = line.split(" ", 1)[1] if " " in line else ""
            self._send_file_to_node(arg_str)
            return True

        if line == ":lpwd":
            self._out(_c("0;36", f"[local cwd] {self.local_cwd}"))
            return True

        if line == ":lcd" or line.startswith(":lcd "):
            sub = line[4:].strip()
            self._run_local_cmd(f"cd {sub}" if sub else "cd")
            return True

        if line == ":lls" or line.startswith(":lls "):
            sub = line[4:].strip()
            self._run_local_cmd(f"ls -la {sub}" if sub else "ls -la")
            return True

        if line == ":reconnect" or (line == "reconnect" and not self.connected):
            self.close_tunnel_socket(lease)
            self.connect_tunnel()
            return True

        if line.startswith(":user "):
            new_user_raw = line[6:].strip()
            try:
                new_user = validate_ssh_user(new_user_raw)
            except RemoteAdminError as exc:
                self._out(_c("1;31", f"[BLOCKED] {exc}"))
                return True
            self.close_tunnel_socket(lease)
            with self.mgr._lock:
                old_user = lease.ssh_user
                lease.ssh_user = new_user
                self.mgr._save_sessions()
                self.mgr._append_audit(
                    "session_user_updated",
                    {"session_id": lease.session_id, "node_id": lease.node_id, "old_user": old_user, "new_user": new_user},
                )
            self._out(_c("1;36", f"[*] Switched SSH user {old_user} -> {new_user}; reconnecting..."))
            self.connect_tunnel()
            return True

        if line in (":shell", ":ssh"):
            self._run_interactive_pty_shell()
            return True

        if line.startswith(":tty ") or line.startswith(":i "):
            sub_cmd = line.split(" ", 1)[1].strip()
            if not sub_cmd:
                self._out("Usage: :tty <remote command>  (forces full interactive PTY allocation)")
                return True
            try:
                self._run_remote_cmd(sub_cmd, tty=True)
            except RemoteAdminError as exc:
                self._out(_c("1;31", f"[BLOCKED] {exc}"))
            return True

        if line.startswith(":sudo "):
            sub_cmd = line[6:].strip()
            if not sub_cmd:
                self._out("Usage: :sudo <remote command>  (e.g. :sudo dmesg -T --level=err,warn | tail -n 30)")
                return True
            try:
                self._run_remote_cmd(f"sudo {sub_cmd}", tty=True)
            except RemoteAdminError as exc:
                self._out(_c("1;31", f"[BLOCKED] {exc}"))
            return True

        if line.startswith(":local ") or line.startswith("!"):
            local_cmd = line[7:].strip() if line.startswith(":local ") else line[1:].strip()
            if not local_cmd:
                self._out("Usage: :local <host command>  (or !<host command>)")
                return True
            try:
                self._run_local_cmd(local_cmd)
            except RemoteAdminError as exc:
                self._out(_c("1;31", f"[BLOCKED] {exc}"))
            return True

        if line == ":unity" or line.startswith(":unity "):
            self._run_unity_cli(line[6:].strip())
            return True

        if line == ":bc" or line.startswith(":bc "):
            self._run_bashcraft_tool(line[3:].strip())
            return True

        if line == ":carrier" or line.startswith(":carrier "):
            self._handle_carrier(line[8:].strip())
            return True

        if line in (":ai", ":ask") or line.startswith((":ai ", ":ask ")):
            q = line.split(" ", 1)[1] if " " in line else ""
            self._ask_ai_copilot(q)
            return True

        if line.startswith(":run "):
            idx_str = line[5:].strip()
            if not idx_str.isdigit():
                self._out("Usage: :run <number>  (runs a numbered suggestion from the last :ai output)")
                return True
            idx = int(idx_str) - 1
            if idx < 0 or idx >= len(self._ai_suggestions):
                self._out(f"No suggestion #{idx + 1}. Run `:ai <question>` first.")
                return True
            chosen = self._ai_suggestions[idx]
            self._out(_c("1;36", f"[*] Executing suggestion #{idx + 1}: {chosen}"))
            return self.handle_line(chosen)

        # Remote kernel & endpoint presets (:kernel, :services, :audit, :net, :clam, :triage)
        if line.startswith(":") and line[1:] in KERNEL_PRESETS:
            preset_key = line[1:]
            desc, preset_cmd = KERNEL_PRESETS[preset_key]
            self._out(_c("1;36", f"[*] Remote {preset_key}: {desc}"))
            try:
                self._run_remote_cmd(preset_cmd, tty=False)
            except RemoteAdminError as exc:
                self._out(_c("1;31", f"[BLOCKED] {exc}"))
            return True

        if line.startswith(":"):
            self._out(_c("1;33", f"Unknown tunnel directive '{line}'. Type `:help` for available commands."))
            return True

        # Default: execute directly on the remote machine via multiplexed key-only SSH
        try:
            self._run_remote_cmd(line, tty=False)
        except RemoteAdminError as exc:
            self._out(_c("1;31", f"[BLOCKED] {exc}"))
        return True

    def _setup_readline(self) -> None:
        try:
            import readline

            local_path_prefixes = (":send ", ":put ", ":upload ", ":lcd ", ":lls ")

            def _completer(text: str, state: int) -> Optional[str]:
                buf = readline.get_line_buffer()
                if buf.startswith(local_path_prefixes):
                    raw_tok = text or ""
                    expanded = os.path.expanduser(raw_tok)
                    if os.path.isabs(expanded):
                        pattern = expanded + "*"
                        use_tilde = raw_tok.startswith("~")
                    else:
                        pattern = str(self.local_cwd / (expanded + "*"))
                        use_tilde = False
                    home_str = str(Path.home())
                    matches: List[str] = []
                    for m in sorted(glob.glob(pattern)):
                        disp = m
                        if use_tilde and disp.startswith(home_str):
                            disp = "~" + disp[len(home_str):]
                        elif not os.path.isabs(expanded):
                            try:
                                disp = str(Path(m).relative_to(self.local_cwd))
                            except ValueError:
                                pass
                        if os.path.isdir(m) and not disp.endswith("/"):
                            disp += "/"
                        matches.append(disp)
                    return matches[state] if state < len(matches) else None

                matches = [c for c in BUILTIN_COMPLETIONS if c.startswith(text)]
                return matches[state] if state < len(matches) else None

            readline.set_completer_delims(" \t\n;")
            readline.set_completer(_completer)
            readline.parse_and_bind("tab: complete")
        except Exception:
            pass

    def run(self) -> int:
        try:
            lease = self._require_live_lease()
        except RemoteAdminError as exc:
            self._out(_c("1;31", f"[BLOCKED] {exc}"))
            return 2

        self._setup_readline()
        self._print_banner(lease)
        self.connect_tunnel()

        warned_low_ttl = False
        try:
            while self._running:
                lease = self._reload_lease()
                if lease is None or lease.status != "active":
                    status = lease.status if lease else "missing"
                    self._out(_c("1;31", f"\n[SESSION TERMINATED] Lease {self.session_id} is now '{status}'."))
                    break
                rem = lease.remaining_seconds()
                if rem <= 120 and not warned_low_ttl:
                    warned_low_ttl = True
                    self._out(_c("1;33", f"[WARNING] Ephemeral lease expires in {_fmt_ttl(rem)}."))
                conn_tag = _c("1;32", "●") if self.connected else _c("1;33", "○")
                prompt = f"{conn_tag} {_c('1;36', f'bashcraft[{lease.node_id}:{self._short_cwd()}|{_fmt_ttl(rem)}]')} > "
                try:
                    raw = self._input(prompt)
                except EOFError:
                    self._out("")
                    self.close_tunnel_socket(lease)
                    self.mgr.close_session(lease.session_id)
                    break
                except KeyboardInterrupt:
                    self._out("^C  (type :exit to close session or :help for commands)")
                    continue
                if not self.handle_line(raw):
                    break
        finally:
            self.close_tunnel_socket()
        return 0
