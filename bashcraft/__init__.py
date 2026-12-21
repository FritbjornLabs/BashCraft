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
    control_socket_path,
    resolve_node_target,
    validate_lan_target,
    validate_local_transfer_source,
    validate_no_reverse_transfer,
    validate_remote_transfer_dest,
)

__all__ = [
    "BashCraftPlugin",
    "BashCraftSecurityError",
    "CLICarrier",
    "CarrierType",
    "RemoteAdminError",
    "RemoteAdminManager",
    "RemoteSessionLease",
    "control_socket_path",
    "detect_available_carriers",
    "resolve_node_target",
    "validate_lan_target",
    "validate_local_transfer_source",
    "validate_no_reverse_transfer",
    "validate_remote_transfer_dest",
    "__version__",
]
