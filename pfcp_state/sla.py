"""Recovery timing and the 2-second first-packet availability contract.

The planner emits a dependency-ordered action list.  This module computes the
critical path (longest dependency chain with modeled step durations) from
recovery trigger to the final VERIFY + gate open for each session, and checks
the acceptance limit of 2000 ms.  The acceptance simulator measures the same
bound with a virtual clock and reports the measured value separately.
"""

from typing import Any, Dict, List, Optional, Tuple

from .models import (
    GATE_OPEN_DURATION_MS,
    SLA_FIRST_PACKET_LIMIT_MS,
    SessionStatus,
    step_duration_ms,
)


def _session_action_ids(evaluation: Dict[str, Any], action_by_id: Dict[str, Dict[str, Any]]) -> List[str]:
    session_key = evaluation["session_key"]
    association_action_id = "ensure-association::{}".format(evaluation.get("association_id") or "")
    ids: List[str] = []
    for action_id in action_by_id:
        if action_id == association_action_id:
            ids.append(action_id)
        elif action_id in {
            "rebuild::{}".format(session_key),
            "verify::{}".format(session_key),
            "quarantine::{}".format(session_key),
        }:
            ids.append(action_id)
        elif "::{}::".format(session_key) in action_id:
            ids.append(action_id)
        elif action_id.startswith("delete-obsolete::{}::".format(session_key)):
            ids.append(action_id)
    return ids


def _critical_path(
    terminal_id: str,
    action_by_id: Dict[str, Dict[str, Any]],
    policy: Dict[str, Any],
) -> Tuple[int, List[str]]:
    memo: Dict[str, int] = {}
    parent: Dict[str, Optional[str]] = {}

    def duration_of(action_id: str) -> int:
        action = action_by_id.get(action_id)
        if action is None:
            return 0
        return step_duration_ms(action.get("action", ""), policy)

    def longest(action_id: str) -> int:
        if action_id in memo:
            return memo[action_id]
        action = action_by_id.get(action_id)
        deps = [dep for dep in (action or {}).get("depends_on", []) if dep in action_by_id]
        best_dep = None
        best_value = 0
        for dep in deps:
            value = longest(dep)
            if best_dep is None or value > best_value:
                best_dep = dep
                best_value = value
        parent[action_id] = best_dep
        memo[action_id] = duration_of(action_id) + best_value
        return memo[action_id]

    total = longest(terminal_id)
    path: List[str] = []
    cursor: Optional[str] = terminal_id
    while cursor is not None:
        path.append(cursor)
        cursor = parent.get(cursor)
    path.reverse()
    return total, path


def build_recovery_sla(engine: Any) -> Dict[str, Any]:
    """Build the per-session first-packet SLA estimate from the recovery plan."""
    policy = getattr(engine, "policy", {}) or {}
    limit_ms = int(policy.get("recovery_sla_limit_ms", SLA_FIRST_PACKET_LIMIT_MS) or SLA_FIRST_PACKET_LIMIT_MS)
    actions = getattr(engine, "recovery_order", []) or []
    action_by_id: Dict[str, Dict[str, Any]] = {
        action["action_id"]: action for action in actions if isinstance(action, dict) and action.get("action_id")
    }

    per_session: List[Dict[str, Any]] = []
    worst_estimate = 0
    all_within = True

    for evaluation in engine.evaluations:
        session_key = evaluation["session_key"]
        verify_id = "verify::{}".format(session_key)
        quarantine_id = "quarantine::{}".format(session_key)
        has_rebuild = any(
            action.get("action") == "REBUILD_SESSION"
            and action.get("session_id") == evaluation["session_id"]
            and action.get("node_id") == evaluation["node_id"]
            for action in actions
        )

        if evaluation.get("blacklisted") or quarantine_id in action_by_id:
            entry = {
                "session_key": session_key,
                "status": evaluation["status"],
                "recovery_mode": "QUARANTINE_MANUAL",
                "estimated_first_packet_ms": None,
                "measured_first_packet_ms": None,
                "sla_limit_ms": limit_ms,
                "sla_met": None,
                "critical_path": [quarantine_id] if quarantine_id in action_by_id else [],
                "critical_path_ms": 0,
                "note": "Blacklisted session requires manual intervention; no automatic traffic restore.",
            }
        elif verify_id not in action_by_id:
            entry = {
                "session_key": session_key,
                "status": evaluation["status"],
                "recovery_mode": "NONE_ALREADY_HEALTHY" if evaluation["status"] == SessionStatus.HEALTHY else "NO_PLAN",
                "estimated_first_packet_ms": 0 if evaluation["status"] == SessionStatus.HEALTHY else None,
                "measured_first_packet_ms": None,
                "sla_limit_ms": limit_ms,
                "sla_met": True if evaluation["status"] == SessionStatus.HEALTHY else None,
                "critical_path": [],
                "critical_path_ms": 0,
                "note": "No recovery actions are required for this session.",
            }
            if evaluation["status"] != SessionStatus.HEALTHY:
                all_within = False
        else:
            critical_ms, path = _critical_path(verify_id, action_by_id, policy)
            estimated_ms = critical_ms + GATE_OPEN_DURATION_MS
            sla_met = estimated_ms <= limit_ms
            all_within = all_within and sla_met
            worst_estimate = max(worst_estimate, estimated_ms)
            entry = {
                "session_key": session_key,
                "status": evaluation["status"],
                "recovery_mode": "FULL_REBUILD" if has_rebuild else "IDEMPOTENT_REPLAY",
                "estimated_first_packet_ms": estimated_ms,
                "measured_first_packet_ms": None,
                "sla_limit_ms": limit_ms,
                "sla_met": sla_met,
                "critical_path": path,
                "critical_path_ms": critical_ms,
                "gate_open_ms": GATE_OPEN_DURATION_MS,
                "note": "Critical path is dependency-ordered; independent QER/FAR steps may run in parallel.",
            }
        per_session.append(entry)

    effective_durations = {
        action_type: step_duration_ms(action_type, policy)
        for action_type in sorted(set(DEFAULT_DURATION_KEYS))
    }
    return {
        "schema": "pfcp-recovery-sla/1.0",
        "limit_seconds": limit_ms / 1000.0,
        "limit_ms": limit_ms,
        "gate_open_duration_ms": GATE_OPEN_DURATION_MS,
        "step_duration_ms": effective_durations,
        "per_session": per_session,
        "worst_case_estimated_first_packet_ms": worst_estimate,
        "all_estimated_within_sla": all_within,
        "measurement_note": (
            "Estimates use modeled bounded step durations; the acceptance simulator "
            "reports measured virtual-clock values."
        ),
    }


DEFAULT_DURATION_KEYS = (
    "ENSURE_ASSOCIATION",
    "REBUILD_SESSION",
    "INSTALL_QER",
    "UPDATE_QER",
    "INSTALL_FAR",
    "UPDATE_FAR",
    "INSTALL_PDR",
    "UPDATE_PDR",
    "DELETE_OBSOLETE_RULE",
    "VERIFY_RULES",
    "QUARANTINE_SESSION",
)
