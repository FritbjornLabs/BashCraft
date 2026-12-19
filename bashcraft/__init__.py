"""
BashCraft - AI-Integrated IT Support & Autonomous CLI Carrier for FritShield Unity.

Copyright (c) 2026 Fritbjorn Labs. All rights reserved.
"""

from __future__ import annotations

__version__ = "0.1.0"

from .carrier import CLICarrier, CarrierType, detect_available_carriers
from .plugin import BashCraftPlugin

__all__ = [
    "BashCraftPlugin",
    "CLICarrier",
    "CarrierType",
    "detect_available_carriers",
    "__version__",
]
