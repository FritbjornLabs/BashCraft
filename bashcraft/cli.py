"""
Command-line interface for BashCraft.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .carrier import CLICarrier, CarrierType, detect_available_carriers
from .plugin import BashCraftPlugin
from .remote_admin import DEFAULT_TTL_MINUTES, RemoteAdminError, RemoteAdminManager

BLOCKED_REVERSE_CLI_ACTIONS = frozenset({"get", "pull", "download", "fetch", "recv", "receive"})


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    if raw_argv and raw_argv[0].lower() in BLOCKED_REVERSE_CLI_ACTIONS:
        print(
            f"[BLOCKED] Strictly one-way policy: 'bashcraft {raw_argv[0]}' is forbidden. "
            "BashCraft only permits Host -> Node file transfers (`bashcraft send <local_path> [remote_dest]`); "
            "Node -> Host downloads/pulls are prohibited.",
            file=sys.stderr,
        )
        return 2

    parser = argparse.ArgumentParser(
        prog="bashcraft",
        description="BashCraft — Autonomous CLI Carrier, Remote Admin Intervention & IT Support Plugin for FritShield",
    )
    sub = parser.add_subparsers(dest="action")

    # status
    sub.add_parser("status", help="Show detected carriers and active harness")

    # exec
    p_exec = sub.add_parser("exec", help="Run a command through the active carrier")
    p_exec.add_argument("cmd", help="Shell command to execute")
    p_exec.add_argument("--root", action="store_true", help="Elevate with pkexec")
    p_exec.add_argument("--carrier", choices=[c.value for c in CarrierType], help="Override carrier")

    # carrier
    p_carrier = sub.add_parser("carrier", help="Inspect or switch the active carrier harness")
    p_carrier.add_argument("name", nargs="?", choices=[c.value for c in CarrierType], help="Switch to carrier")

    # remote (Integrated Remote Admin Intervention)
    p_remote = sub.add_parser(
        "remote",
        help="Request or launch an ephemeral, key-only LAN SSH admin intervention session to a paired node",
    )
    p_remote.add_argument("node_id", help="Target paired node_id (e.g. aaron-HP-Laptop-14-fq0xxx)")
    p_remote.add_argument("--host", dest="host_target", help="Explicit LAN IP or .local mDNS target")
    p_remote.add_argument("--user", dest="ssh_user", help="Remote SSH username (default: current user)")
    p_remote.add_argument("--port", dest="ssh_port", type=int, default=22, help="SSH port (default: 22)")
    p_remote.add_argument(
        "--ttl",
        dest="ttl_minutes",
        type=int,
        default=DEFAULT_TTL_MINUTES,
        help=f"Session lease duration in minutes (1-60, default: {DEFAULT_TTL_MINUTES})",
    )
    p_remote.add_argument(
        "--reason",
        default="AI recovery failed — human operator intervention",
        help="Operational reason recorded in the audit ledger",
    )
    p_remote.add_argument("--cmd", dest="remote_cmd", help="Optional single audited recovery command over key-only SSH")
    p_remote.add_argument("--identity", dest="identity_file", help="Optional SSH private key path")
    p_remote.add_argument(
        "--approve",
        action="store_true",
        help="Explicitly confirm human-operator approval and launch immediately",
    )
    p_remote.add_argument("--approved-by", default="host_operator", help="Approving human operator label")
    p_remote.add_argument("--dry-run", action="store_true", help="Validate and show launch command without executing SSH")
    p_remote.add_argument("--raw-ssh", action="store_true", help="Launch plain SSH window instead of specialized BashCraft Tunnel Console")
    p_remote.add_argument("--json", dest="as_json", action="store_true", help="Output structured JSON")

    # tunnel (Specialized Pop-Up Remote Admin Tunnel Console)
    p_tunnel = sub.add_parser(
        "tunnel",
        help="Run the specialized interactive BashCraft Remote Admin Tunnel console for an active session lease",
    )
    p_tunnel.add_argument("session_id", help="Active session_id (e.g. rem-a1b2c3d4e5f6)")
    p_tunnel.add_argument("--identity", dest="identity_file", help="Optional SSH private key path")
    p_tunnel.add_argument("--state-file", dest="state_file", help="Optional custom session state file path")
    p_tunnel.add_argument("--audit-ledger", dest="audit_ledger", help="Optional custom audit ledger path")

    # send (One-way Host -> Node file transfer over existing BashCraft SSH tunnel)
    p_send = sub.add_parser(
        "send",
        aliases=["put", "upload"],
        help="Send local Host file(s) or folder(s) to a paired node over an active BashCraft SSH tunnel (Host -> Node ONLY)",
    )
    p_send.add_argument(
        "paths",
        nargs="+",
        help="Local Host path(s), optionally followed by remote destination path (or use --to <remote_dest>)",
    )
    p_send.add_argument(
        "--to",
        "--dest",
        dest="remote_dest",
        help="Explicit remote destination path on the target node (default: remote home '.')",
    )
    p_send.add_argument(
        "--session",
        dest="session_id",
        help="Active BashCraft session_id (defaults to $BASHCRAFT_TUNNEL_SESSION or sole active session)",
    )
    p_send.add_argument(
        "--node",
        dest="node_id",
        help="Target paired node_id with an active BashCraft tunnel session",
    )
    p_send.add_argument("-r", "--recursive", action="store_true", help="Recursively send directories (auto-enabled for folders)")
    p_send.add_argument("-p", "--preserve", action="store_true", help="Preserve file modification times and modes")
    p_send.add_argument(
        "--resume",
        action="store_true",
        help="Use resumable rsync (--partial) over the SSH tunnel for multi-GB backup archives",
    )
    p_send.add_argument(
        "--checksum",
        action="store_true",
        help="Force pre-transfer SHA-256 checksum even for large files (>512 MiB)",
    )
    p_send.add_argument(
        "--timeout",
        dest="timeout_sec",
        type=float,
        default=0.0,
        help="Optional wall-clock timeout in seconds (default: 0 = unlimited for multi-GB transfers)",
    )
    p_send.add_argument("--identity", dest="identity_file", help="Optional SSH private key path")
    p_send.add_argument("--state-file", dest="state_file", help="Optional custom session state file path")
    p_send.add_argument("--audit-ledger", dest="audit_ledger", help="Optional custom audit ledger path")
    p_send.add_argument("--dry-run", action="store_true", help="Validate and show transfer command without executing scp")
    p_send.add_argument("--json", dest="as_json", action="store_true", help="Output structured JSON")

    # sessions
    p_sessions = sub.add_parser("sessions", help="List BashCraft remote admin intervention leases")
    p_sessions.add_argument("--all", dest="include_closed", action="store_true", help="Include closed/expired/revoked leases")
    p_sessions.add_argument("--json", dest="as_json", action="store_true", help="Output structured JSON")

    # revoke
    p_revoke = sub.add_parser("revoke", help="Immediately revoke a remote admin intervention lease")
    p_revoke.add_argument("session_id", help="Lease session_id (e.g. rem-a1b2c3d4e5f6)")
    p_revoke.add_argument("--reason", default="Revoked via BashCraft CLI", help="Revocation reason")
    p_revoke.add_argument("--json", dest="as_json", action="store_true", help="Output structured JSON")

    # audit-verify
    sub.add_parser("audit-verify", help="Verify SHA-256 hash chain integrity of the remote admin audit ledger")

    args = parser.parse_args(raw_argv)

    carrier = CLICarrier()

    if not args.action or args.action == "status":
        print("=== BashCraft Carrier Status ===")
        print(f"Active Carrier: {carrier.active_carrier.value.upper()}")
        print("\nInstalled Carriers:")
        for name, info in carrier.list_carriers().items():
            mark = "[ACTIVE]" if info["active"] else ("[INSTALLED]" if info["available"] else "[NOT FOUND]")
            print(f"  {name:<12} {mark:<14} path={info['path'] or 'n/a'}")
        active_sessions = RemoteAdminManager().list_sessions(include_closed=False)
        print(f"\nRemote Admin Intervention Leases (active/pending): {len(active_sessions)}")
        return 0

    if args.action == "carrier":
        if args.name:
            chosen = CarrierType(args.name)
            if carrier.set_carrier(chosen):
                print(f"[OK] Switched active carrier to: {chosen.value}")
                return 0
            print(f"[ERROR] Carrier '{chosen.value}' is not installed or available on this system.", file=sys.stderr)
            return 1
        print(f"Active Carrier: {carrier.active_carrier.value}")
        return 0

    if args.action == "exec":
        plugin = BashCraftPlugin(preferred_carrier=CarrierType(args.carrier) if args.carrier else None)
        try:
            plugin.validate_command(args.cmd)
        except Exception as exc:
            print(f"[BLOCKED] Security check failed: {exc}", file=sys.stderr)
            return 2

        print(f"[*] Dispatching via {plugin.carrier.active_carrier.value} (pkexec={args.root})...")
        res = plugin.execute_approved_command(args.cmd, requires_root=args.root)
        print(res["output"])
        return res["returncode"]

    if args.action == "remote":
        plugin = BashCraftPlugin()
        try:
            staged = plugin.request_remote_intervention(
                args.node_id,
                host_target=args.host_target,
                ssh_user=args.ssh_user,
                ssh_port=args.ssh_port,
                ttl_minutes=args.ttl_minutes,
                reason=args.reason,
                requested_by="operator",
                remote_cmd=args.remote_cmd,
            )
            session = staged["session"]
            if args.approve:
                result = plugin.approve_and_launch_remote_intervention(
                    session["session_id"],
                    approved_by=args.approved_by,
                    identity_file=args.identity_file,
                    dry_run=args.dry_run,
                    raw_ssh=getattr(args, "raw_ssh", False),
                )
                if args.as_json:
                    print(json.dumps({"ok": result.get("ok", False), "session": session, "launch": result}, indent=2))
                else:
                    if result.get("ok"):
                        print(
                            f"[OK] Remote admin session {session['session_id']} active for "
                            f"{session['ssh_user']}@{session['host_target']} (TTL {session['ttl_minutes']}m)."
                        )
                        if result.get("output"):
                            print(result["output"])
                        elif result.get("argv"):
                            print(f"[*] Launch argv: {' '.join(result['argv'])}")
                    else:
                        print(f"[ERROR] {result.get('error') or result.get('output') or 'Failed'}", file=sys.stderr)
                return 0 if result.get("ok") else 1

            if args.as_json:
                print(json.dumps(staged, indent=2))
            else:
                print(
                    f"[PENDING APPROVAL] Session {session['session_id']} staged for "
                    f"{session['ssh_user']}@{session['host_target']} ({session['node_id']}, TTL={session['ttl_minutes']}m).\n"
                    f"Re-run with --approve or approve in FritShield Unity HUD to launch."
                )
            return 0
        except RemoteAdminError as exc:
            if args.as_json:
                print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            else:
                print(f"[BLOCKED] {exc}", file=sys.stderr)
            return 2

    if args.action == "tunnel":
        from .tunnel_shell import BashCraftTunnelShell

        mgr = RemoteAdminManager(
            audit_ledger_path=Path(args.audit_ledger) if args.audit_ledger else None,
            state_file_path=Path(args.state_file) if args.state_file else None,
        )
        shell = BashCraftTunnelShell(mgr, args.session_id, identity_file=args.identity_file)
        return shell.run()

    if args.action in ("send", "put", "upload"):
        mgr = RemoteAdminManager(
            audit_ledger_path=Path(args.audit_ledger) if args.audit_ledger else None,
            state_file_path=Path(args.state_file) if args.state_file else None,
        )
        try:
            lease = mgr.find_active_session(session_id=args.session_id, node_id=args.node_id)
            if args.remote_dest is not None:
                local_sources = list(args.paths)
                remote_dest: Optional[str] = args.remote_dest
            elif len(args.paths) == 1:
                local_sources = [args.paths[0]]
                remote_dest = None
            else:
                local_sources = list(args.paths[:-1])
                remote_dest = args.paths[-1]

            use_stream = (not args.as_json) and (not args.dry_run) and sys.stdout.isatty()
            result = mgr.send_file_to_node(
                lease.session_id,
                local_sources,
                remote_dest,
                recursive=bool(args.recursive),
                preserve=bool(args.preserve),
                resume=bool(args.resume),
                verify_checksum=True if args.checksum else None,
                identity_file=args.identity_file,
                timeout_sec=args.timeout_sec if args.timeout_sec and args.timeout_sec > 0 else None,
                stream_progress=use_stream,
                dry_run=bool(args.dry_run),
            )
            if args.as_json:
                print(json.dumps(result, indent=2))
            else:
                if result.get("ok"):
                    mux = "reused existing SSH ControlMaster" if result.get("reused_control_master") else str(result.get("protocol") or "dry-run")
                    sha = result.get("sha256")
                    sha_part = f", sha256={sha[:16]}..." if sha else ""
                    prefix = "[DRY-RUN Host -> Node]" if result.get("dry_run") else "[SENT Host -> Node]"
                    print(
                        f"{prefix} {', '.join(result['local_paths'])} -> "
                        f"{result['ssh_user']}@{result['host_target']}:{result['remote_dest']} "
                        f"(session={result['session_id']}, files={result['file_count']}, "
                        f"bytes={result['total_bytes']}{sha_part}, transport={mux})"
                    )
                else:
                    print(f"[ERROR] {result.get('output') or 'Transfer failed'}", file=sys.stderr)
            return 0 if result.get("ok") else 1
        except RemoteAdminError as exc:
            if args.as_json:
                print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            else:
                print(f"[BLOCKED] {exc}", file=sys.stderr)
            return 2

    if args.action == "sessions":
        mgr = RemoteAdminManager()
        sessions = mgr.list_sessions(include_closed=args.include_closed)
        if args.as_json:
            print(json.dumps({"ok": True, "sessions": sessions}, indent=2))
            return 0
        if not sessions:
            print("No BashCraft remote admin sessions found.")
            return 0
        print("=== BashCraft Remote Admin Sessions ===")
        for s in sessions:
            rem = f"{s.get('remaining_seconds', 0)}s left" if s["status"] == "active" else s["status"]
            print(f"  {s['session_id']}  {s['node_id']} ({s['ssh_user']}@{s['host_target']}:{s['ssh_port']})  [{rem}]  {s['reason']}")
        return 0

    if args.action == "revoke":
        mgr = RemoteAdminManager()
        try:
            lease = mgr.revoke_session(args.session_id, reason=args.reason)
            if args.as_json:
                print(json.dumps({"ok": True, "session": lease.to_dict()}, indent=2))
            else:
                print(f"[OK] Revoked remote admin session {lease.session_id} ({lease.node_id}).")
            return 0
        except RemoteAdminError as exc:
            if args.as_json:
                print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            else:
                print(f"[ERROR] {exc}", file=sys.stderr)
            return 1

    if args.action == "audit-verify":
        ok, count, msg = RemoteAdminManager().verify_audit_chain()
        print(f"[{'OK' if ok else 'FAIL'}] {msg} (entries={count})")
        return 0 if ok else 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
