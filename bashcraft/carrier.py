"""
Carrier runner module for BashCraft.

Prefers Antigravity CLI (`agy`) as the primary AI consultant & engineering carrier,
with OpenCode CLI as fallback and system Bash as final fallback.
"""

from __future__ import annotations

import enum
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


class CarrierType(str, enum.Enum):
    ANTIGRAVITY = "antigravity"
    OPENCODE = "opencode"
    BASH = "bash"


@dataclass(frozen=True)
class CarrierInfo:
    carrier_type: CarrierType
    binary_path: Optional[str]
    available: bool
    version: Optional[str] = None


def detect_available_carriers() -> Dict[CarrierType, CarrierInfo]:
    """Inspects the local system for installed CLI carrier harnesses."""
    out: Dict[CarrierType, CarrierInfo] = {}

    # 1. Antigravity CLI (`agy`, primary preferred carrier)
    local_agy = Path.home() / ".local" / "bin" / "agy"
    antigravity_bin = (
        shutil.which("agy")
        or (str(local_agy) if local_agy.is_file() and os.access(local_agy, os.X_OK) else None)
        or shutil.which("antigravity")
    )
    out[CarrierType.ANTIGRAVITY] = CarrierInfo(
        carrier_type=CarrierType.ANTIGRAVITY,
        binary_path=antigravity_bin,
        available=bool(antigravity_bin and os.path.isfile(antigravity_bin)),
    )

    # 2. OpenCode CLI (fallback carrier)
    opencode_bin = shutil.which("opencode") or shutil.which("open-code")
    out[CarrierType.OPENCODE] = CarrierInfo(
        carrier_type=CarrierType.OPENCODE,
        binary_path=opencode_bin,
        available=bool(opencode_bin and os.path.isfile(opencode_bin)),
    )

    # 3. Direct Bash fallback
    bash_bin = shutil.which("bash") or "/bin/bash"
    out[CarrierType.BASH] = CarrierInfo(
        carrier_type=CarrierType.BASH,
        binary_path=bash_bin,
        available=bool(os.path.isfile(bash_bin)),
    )

    return out


class CLICarrier:
    """Manages active carrier selection and command formulation."""

    def __init__(self, preferred_carrier: Optional[CarrierType] = None):
        self._carriers = detect_available_carriers()
        if preferred_carrier and self._carriers.get(preferred_carrier, CarrierInfo(preferred_carrier, None, False)).available:
            self._active_carrier = preferred_carrier
        elif self._carriers[CarrierType.ANTIGRAVITY].available:
            self._active_carrier = CarrierType.ANTIGRAVITY
        elif self._carriers[CarrierType.OPENCODE].available:
            self._active_carrier = CarrierType.OPENCODE
        else:
            self._active_carrier = CarrierType.BASH

    @property
    def active_carrier(self) -> CarrierType:
        return self._active_carrier

    def set_carrier(self, carrier: CarrierType) -> bool:
        """Switch active carrier. Returns True if switch succeeded."""
        info = self._carriers.get(carrier)
        if info and info.available:
            self._active_carrier = carrier
            return True
        return False

    def list_carriers(self) -> Dict[str, Dict[str, object]]:
        return {
            c.value: {
                "available": info.available,
                "path": info.binary_path,
                "active": c == self._active_carrier,
            }
            for c, info in self._carriers.items()
        }

    def format_command(self, cmd: str, requires_root: bool = False) -> List[str]:
        """
        Builds the argument vector to execute a command through the carrier.
        When requires_root is True, elevates via pkexec so GUI/terminal prompts appear.
        """
        clean_cmd = str(cmd or "").strip()
        if not clean_cmd:
            raise ValueError("Command string cannot be empty")

        if requires_root:
            return ["pkexec", "/bin/bash", "-c", clean_cmd]

        if self._active_carrier == CarrierType.ANTIGRAVITY and self._carriers[CarrierType.ANTIGRAVITY].available:
            bin_path = self._carriers[CarrierType.ANTIGRAVITY].binary_path or "agy"
            return [bin_path, "-p", clean_cmd]

        if self._active_carrier == CarrierType.OPENCODE and self._carriers[CarrierType.OPENCODE].available:
            bin_path = self._carriers[CarrierType.OPENCODE].binary_path or "opencode"
            # Carrier mode: run fixed command in opencode runner
            return [bin_path, "run", clean_cmd]

        return ["/bin/bash", "-c", clean_cmd]

    def execute_direct(self, cmd: str, requires_root: bool = False, timeout_sec: float = 30.0) -> Tuple[int, str]:
        """Direct execution helper (used only after operator approval)."""
        argv = self.format_command(cmd, requires_root=requires_root)
        try:
            res = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_sec)
            out = (res.stdout or "").strip()
            if res.stderr and res.stderr.strip():
                out = (out + "\n" + res.stderr.strip()).strip()
            return res.returncode, out or "(no output)"
        except subprocess.TimeoutExpired:
            return 124, f"Command timed out after {timeout_sec}s"
        except FileNotFoundError as exc:
            return 127, f"Carrier executable missing: {exc}"
        except Exception as exc:
            return 1, f"Execution failed: {type(exc).__name__}: {exc}"
