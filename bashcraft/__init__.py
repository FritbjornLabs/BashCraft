"""
BashCraft - AI-Integrated IT Support & Autonomous CLI Carrier for FritShield Unity.

Copyright (c) 2026 Fritbjorn Labs. All rights reserved.
"""

from __future__ import annotations

__version__ = "0.2.0"

from .carrier import CLICarrier, CarrierType, detect_available_carriers
from .plugin import BashCraftPlugin, BashCraftSecurityError
from .remote_admin import (
    RemoteAdminError,
    RemoteAdminManager,
    RemoteSessionLease,
    resolve_node_target,
    validate_lan_target,
)

__all__ = [
    "BashCraftPlugin",
    "BashCraftSecurityError",
    "CLICarrier",
    "CarrierType",
    "RemoteAdminError",
    "RemoteAdminManager",
    "RemoteSessionLease",
    "detect_available_carriers",
    "resolve_node_target",
    "validate_lan_target",
    "__version__",
]
