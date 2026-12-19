"""
Command-line interface for BashCraft.
"""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from .carrier import CLICarrier, CarrierType, detect_available_carriers
from .plugin import BashCraftPlugin


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bashcraft",
        description="BashCraft — Autonomous CLI Carrier & IT Support Plugin for FritShield",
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

    args = parser.parse_args(argv)

    carrier = CLICarrier()

    if not args.action or args.action == "status":
        print("=== BashCraft Carrier Status ===")
        print(f"Active Carrier: {carrier.active_carrier.value.upper()}")
        print("\nInstalled Carriers:")
        for name, info in carrier.list_carriers().items():
            mark = "[ACTIVE]" if info["active"] else ("[INSTALLED]" if info["available"] else "[NOT FOUND]")
            print(f"  {name:<12} {mark:<14} path={info['path'] or 'n/a'}")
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

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
