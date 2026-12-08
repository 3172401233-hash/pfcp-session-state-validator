"""Offline PFCP user-plane rule state validator and recovery planner.

This package only analyzes supplied JSON state. It does not open PFCP sockets
or communicate with a real SMF, UPF, or core network.
"""

from .engine import PFCPStateEngine, analyze_scenario, load_scenario_file
from .planner import build_recovery_order
from .sla import build_recovery_sla
from .traffic import (
    DataPlane,
    PacketPipeline,
    build_traffic_control_order,
    evaluate_gate,
)

__version__ = "1.0.0"

__all__ = [
    "PFCPStateEngine",
    "analyze_scenario",
    "load_scenario_file",
    "build_recovery_order",
    "build_recovery_sla",
    "build_traffic_control_order",
    "evaluate_gate",
    "DataPlane",
    "PacketPipeline",
    "__version__",
]
