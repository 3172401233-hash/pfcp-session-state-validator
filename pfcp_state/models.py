"""Constants and small serializable domain objects."""

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


class RuleKind:
    PDR = "PDR"
    FAR = "FAR"
    QER = "QER"
    ALL = ("PDR", "FAR", "QER")


class RuleStatus:
    INSTALLED = "INSTALLED"
    MISSING = "MISSING"
    FAILED = "FAILED"
    STALE_VERSION = "STALE_VERSION"
    OBSOLETE_ACTIVE = "OBSOLETE_ACTIVE"
    LOST_AFTER_RESTART = "LOST_AFTER_RESTART"
    UNKNOWN = "UNKNOWN"


class RestartClassification:
    NONE = "NONE"
    REPLAYABLE = "REPLAYABLE"
    REBUILD_REQUIRED = "REBUILD_REQUIRED"


class SessionStatus:
    HEALTHY = "HEALTHY"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    REBUILD_REQUIRED = "REBUILD_REQUIRED"
    BLACKLISTED = "BLACKLISTED"


class ActionType:
    ENSURE_ASSOCIATION = "ENSURE_ASSOCIATION"
    REBUILD_SESSION = "REBUILD_SESSION"
    INSTALL_QER = "INSTALL_QER"
    UPDATE_QER = "UPDATE_QER"
    INSTALL_FAR = "INSTALL_FAR"
    UPDATE_FAR = "UPDATE_FAR"
    INSTALL_PDR = "INSTALL_PDR"
    UPDATE_PDR = "UPDATE_PDR"
    DELETE_OBSOLETE_RULE = "DELETE_OBSOLETE_RULE"
    VERIFY_RULES = "VERIFY_RULES"
    QUARANTINE_SESSION = "QUARANTINE_SESSION"
    MANUAL_REVIEW = "MANUAL_REVIEW"


@dataclass
class RuleState:
    kind: str
    rule_id: str
    desired_version: int = 1
    status: str = RuleStatus.MISSING
    reason: str = ""
    severity: str = "CRITICAL"
    current_version: Optional[int] = None
    active: bool = False
    last_cause: str = ""
    references: Dict[str, List[str]] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RecoveryAction:
    action_id: str
    action: str
    order: int = 0
    node_id: str = ""
    session_id: str = ""
    kind: Optional[str] = None
    rule_id: Optional[str] = None
    mode: str = "RECONCILE"
    reason: str = ""
    depends_on: List[str] = field(default_factory=list)
    parameters: Dict[str, Any] = field(default_factory=dict)
    priority: int = 100

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class TrafficDecision:
    """Data-plane gate verdicts, kept separate from control-plane acceptance."""

    ALLOW = "ALLOW"
    DROP_ALL = "DROP_ALL"
    QUARANTINE = "QUARANTINE"


class GateMode:
    OPEN = "OPEN"
    CLOSED = "CLOSED"


class AcceptanceScenario:
    """Names of the acceptance simulations exercised by the simulator."""

    PARTIAL_RESPONSE = "partial_response"
    DUPLICATE_SESSION = "duplicate_session"
    NODE_RESTART = "node_restart"


#: The acceptance contract requires first-packet availability within 2 seconds
#: after an association recovery.
SLA_FIRST_PACKET_LIMIT_SECONDS = 2.0
SLA_FIRST_PACKET_LIMIT_MS = 2000


#: Conservative default per-step virtual durations (milliseconds) used by the
#: offline SLA estimate and the deterministic acceptance simulator.  They model
#: bounded, locally executed PFCP reconciliation steps and are not wire timings.
DEFAULT_STEP_DURATION_MS: Dict[str, int] = {
    ActionType.ENSURE_ASSOCIATION: 220,
    ActionType.REBUILD_SESSION: 320,
    ActionType.INSTALL_QER: 55,
    ActionType.UPDATE_QER: 55,
    ActionType.INSTALL_FAR: 50,
    ActionType.UPDATE_FAR: 50,
    ActionType.INSTALL_PDR: 60,
    ActionType.UPDATE_PDR: 60,
    ActionType.DELETE_OBSOLETE_RULE: 35,
    ActionType.VERIFY_RULES: 120,
    ActionType.QUARANTINE_SESSION: 0,
    ActionType.MANUAL_REVIEW: 0,
}

GATE_OPEN_DURATION_MS = 15


def step_duration_ms(action_type: str, policy: Optional[Dict[str, Any]] = None) -> int:
    """Return the modeled duration for a recovery action type."""
    durations = DEFAULT_STEP_DURATION_MS
    if isinstance(policy, dict) and isinstance(policy.get("step_durations_ms"), dict):
        durations = dict(DEFAULT_STEP_DURATION_MS)
        for key, value in policy["step_durations_ms"].items():
            try:
                durations[str(key).upper()] = max(0, int(value))
            except (TypeError, ValueError):
                continue
    return int(durations.get(str(action_type).upper(), 50))
