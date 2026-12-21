"""
Command-line interface for BashCraft.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .carrier import CLICarrier, CarrierType, detect_available_carriers
from .plugin import BashCraftPlugin
from .remote_admin import DEFAULT_TTL_MINUTES, RemoteAdminError, RemoteAdminManager


def main(argv: Optional[List[str]] = None) -> int:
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

    args = parser.parse_args(argv)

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
        from pathlib import Path
        from .tunnel_shell import BashCraftTunnelShell

        mgr = RemoteAdminManager(
            audit_ledger_path=Path(args.audit_ledger) if args.audit_ledger else None,
            state_file_path=Path(args.state_file) if args.state_file else None,
        )
        shell = BashCraftTunnelShell(mgr, args.session_id, identity_file=args.identity_file)
        return shell.run()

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
