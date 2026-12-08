"""Data-plane traffic gating and a deterministic packet forwarding model.

The validator is offline: it never opens PFCP sockets or sends real packets.
This module does two things:

1. Turns an evaluated session into an explicit *traffic gate* decision that is
   independent of the control-plane establishment result.  A session whose rules
   are not fully installed/verified is gated closed so its business traffic is
   zero instead of silently using stale PDR/FAR/QER state.
2. Provides a small in-memory UPF-style forwarding pipeline
   (PDR match -> FAR action/tunnel -> QER gate) used by the acceptance
   simulator to verify the zero-traffic, correct-tunnel and no-duplicate-rule
   invariants.
"""

from typing import Any, Dict, List, Optional, Tuple

from .models import (
    GateMode,
    RuleKind,
    SessionStatus,
    TrafficDecision,
)

TRAFFIC_POLICY: Dict[str, Any] = {
    "incomplete_session_business_traffic": "ZERO",
    "gate_enforcement_point": "UPF_INGRESS_BEFORE_PDR_MATCH",
    "unknown_session_default": TrafficDecision.DROP_ALL,
    "readiness_requires": [
        "association_up",
        "all_desired_rules_installed_at_desired_version",
        "pdr_to_far_qer_references_resolved",
        "no_active_obsolete_routing_rules",
        "no_restart_rebuild_pending",
        "not_blacklisted",
    ],
}

ASSOCIATION_UP_STATES = {"UP", "ESTABLISHED", "CONNECTED", "ACTIVE", "READY"}
ROUTING_RULE_KINDS = {RuleKind.PDR, RuleKind.FAR}
QER_CLOSED_STATES = {"CLOSED", "LOCKED", "BLOCKED", "BLOCK"}
FAR_DROP_ACTIONS = {"DROP", "DISCARD", "DROP_ALL", "NO_FORWARD", "DENY"}


def evaluate_gate(evaluation: Dict[str, Any]) -> Dict[str, Any]:
    """Derive the enforceable traffic gate for one evaluated session."""
    session_key = evaluation["session_key"]
    reason_codes: List[str] = []
    reasons: List[str] = []

    established = evaluation.get("establishment_accepted")
    if established is False:
        reason_codes.append("CONTROL_PLANE_REJECTED")
        reasons.append("Session establishment response was rejected by the control plane")

    if evaluation.get("blacklisted"):
        reason_codes.append("BLACKLISTED")
        reasons.extend(evaluation.get("blacklist_reasons") or ["Session is blacklisted"])
        decision = TrafficDecision.QUARANTINE
    elif evaluation.get("restart_classification") == "REBUILD_REQUIRED":
        reason_codes.append("REBUILD_REQUIRED")
        reasons.append(
            "Restart invalidated the user-plane rule state; the session must be "
            "fully rebuilt and verified before traffic is allowed"
        )
        decision = TrafficDecision.DROP_ALL
    elif evaluation.get("status") != SessionStatus.HEALTHY:
        decision = TrafficDecision.DROP_ALL
        for item in evaluation.get("missing_rules", []):
            code = "RULE_{}".format(item.get("status", "UNKNOWN"))
            if code not in reason_codes:
                reason_codes.append(code)
            reasons.append(
                "{} {} is {}".format(item.get("kind"), item.get("rule_id"), item.get("status"))
            )
        for issue in evaluation.get("dependency_issues", []):
            issue_code = str(issue.get("issue", "UNRESOLVED"))
            code = issue_code if issue_code.startswith("DEPENDENCY_") else "DEPENDENCY_{}".format(issue_code)
            if code not in reason_codes:
                reason_codes.append(code)
            reasons.append(issue.get("reason", "unresolved rule dependency"))
        if not reason_codes:
            reason_codes.append("SESSION_{}".format(evaluation.get("status", "UNKNOWN")))
            reasons.append("Session status is {}".format(evaluation.get("status")))
    else:
        association_state = str(evaluation.get("association_state", "UNKNOWN")).upper()
        obsolete_routing = [
            item
            for item in evaluation.get("obsolete_rules", [])
            if item.get("kind") in ROUTING_RULE_KINDS and item.get("active", True)
        ]
        if association_state not in ASSOCIATION_UP_STATES:
            reason_codes.append("ASSOCIATION_NOT_UP")
            reasons.append("PFCP association state is {}".format(association_state))
            decision = TrafficDecision.DROP_ALL
        elif obsolete_routing:
            reason_codes.append("OBSOLETE_ROUTING_RULES")
            reasons.append(
                "Active obsolete PDR/FAR rules can steer traffic to old tunnels: "
                + ", ".join(
                    "{}:{}".format(item.get("kind"), item.get("rule_id"))
                    for item in obsolete_routing
                )
            )
            decision = TrafficDecision.DROP_ALL
        else:
            decision = TrafficDecision.ALLOW

    allowed = decision == TrafficDecision.ALLOW
    if decision == TrafficDecision.QUARANTINE:
        gate_action = "QUARANTINE_OR_DRAIN"
        traffic_action = "QUARANTINE_DRAIN"
        reopen_after_verify = False
    elif allowed:
        gate_action = "OPEN_GATE"
        traffic_action = "FORWARD"
        reopen_after_verify = False
    else:
        gate_action = "CLOSE_GATE_DROP_ALL"
        traffic_action = "DROP_ALL"
        reopen_after_verify = not evaluation.get("blacklisted", False)

    return {
        "session_key": session_key,
        "node_id": evaluation.get("node_id", ""),
        "session_id": evaluation.get("session_id", ""),
        "association_id": evaluation.get("association_id", ""),
        "control_plane_accepted": established,
        "user_plane_ready": allowed,
        "traffic_allowed": allowed,
        "decision": decision,
        "gate_mode": GateMode.OPEN if allowed else GateMode.CLOSED,
        "gate_action": gate_action,
        "traffic_action": traffic_action,
        "business_traffic": "ALLOWED" if allowed else "ZERO",
        "reopens_after_verify": reopen_after_verify,
        "reason_codes": reason_codes,
        "reasons": reasons,
        "enforcement_point": TRAFFIC_POLICY["gate_enforcement_point"],
        "idempotency_key": "traffic-gate::{}".format(session_key),
    }


def build_traffic_control_order(gates: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Order gate enforcement actions: close/quarantine first, opens last."""
    ordered = sorted(
        gates,
        key=lambda gate: (
            0 if gate["decision"] == TrafficDecision.DROP_ALL else 1 if gate["decision"] == TrafficDecision.QUARANTINE else 2,
            gate["session_key"],
        ),
    )
    control_actions: List[Dict[str, Any]] = []
    for index, gate in enumerate(ordered, start=1):
        if gate["decision"] == TrafficDecision.ALLOW:
            phase = "KEEP_OPEN"
        elif gate["decision"] == TrafficDecision.QUARANTINE:
            phase = "QUARANTINE_NOW"
        else:
            phase = "CLOSE_BEFORE_RECOVERY"
        control_actions.append(
            {
                "control_id": "traffic-control::{}::{}".format(gate["session_key"], gate["gate_action"]),
                "order": index,
                "domain": "TRAFFIC_GATE",
                "action": gate["gate_action"],
                "phase": phase,
                "node_id": gate["node_id"],
                "session_id": gate["session_id"],
                "session_key": gate["session_key"],
                "decision": gate["decision"],
                "traffic_action": gate["traffic_action"],
                "depends_on": [],
                "parameters": {
                    "enforcement_point": gate["enforcement_point"],
                    "business_traffic": gate["business_traffic"],
                    "reason_codes": gate["reason_codes"],
                    "idempotency_key": gate["idempotency_key"],
                    "reopens_after_verify": gate["reopens_after_verify"],
                    "dry_run": True,
                },
            }
        )
    return control_actions


def normalize_teid(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    return text.lstrip("0") or "0"


def direction_for_interface(source_interface: Any) -> Optional[str]:
    interface = str(source_interface or "").strip().upper()
    if interface in {"ACCESS", "ACCESS_INTERFACE", "UE", "RAN", "N3"}:
        return "uplink"
    if interface in {"CORE", "CORE_INTERFACE", "N6", "N4", "SGI"}:
        return "downlink"
    return None


class DataPlane:
    """Idempotent in-memory UPF rule table keyed by session and rule identity."""

    def __init__(self) -> None:
        self.rules: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        self.install_calls: List[Dict[str, Any]] = []
        self.remove_calls: List[Dict[str, Any]] = []
        self._idempotency_keys: set = set()

    @staticmethod
    def key(session_key: str, kind: str, rule_id: Any) -> Tuple[str, str, str]:
        return session_key, str(kind).upper(), str(rule_id)

    def install(
        self,
        session_key: str,
        kind: str,
        rule_id: Any,
        spec: Optional[Dict[str, Any]] = None,
        version: Any = None,
        at_ms: int = 0,
        idem_key: Optional[str] = None,
    ) -> bool:
        rule_key = self.key(session_key, kind, rule_id)
        replaced = rule_key in self.rules
        try:
            normalized_version = int(version) if version is not None else 1
        except (TypeError, ValueError):
            normalized_version = 1
        self.rules[rule_key] = {
            "session_key": session_key,
            "kind": str(kind).upper(),
            "rule_id": str(rule_id),
            "version": normalized_version,
            "spec": spec or {},
            "installed_at_ms": int(at_ms),
        }
        duplicate_idempotent_call = False
        if idem_key is not None:
            duplicate_idempotent_call = idem_key in self._idempotency_keys
            self._idempotency_keys.add(idem_key)
        self.install_calls.append(
            {
                "session_key": session_key,
                "kind": str(kind).upper(),
                "rule_id": str(rule_id),
                "version": normalized_version,
                "at_ms": int(at_ms),
                "replaced_existing_instance": replaced,
                "idempotency_key": idem_key,
                "duplicate_idempotent_call": duplicate_idempotent_call,
            }
        )
        return not replaced

    def remove(self, session_key: str, kind: str, rule_id: Any, at_ms: int = 0) -> bool:
        rule_key = self.key(session_key, kind, rule_id)
        existed = self.rules.pop(rule_key, None) is not None
        self.remove_calls.append(
            {
                "session_key": session_key,
                "kind": str(kind).upper(),
                "rule_id": str(rule_id),
                "at_ms": int(at_ms),
                "existed": existed,
            }
        )
        return existed

    def flush_session(self, session_key: str, at_ms: int = 0) -> int:
        removed = [key for key in self.rules if key[0] == session_key]
        for key in removed:
            self.rules.pop(key, None)
        self.remove_calls.append(
            {"session_key": session_key, "kind": "*", "rule_id": "*", "at_ms": int(at_ms), "existed": bool(removed)}
        )
        return len(removed)

    def flush_node(self, node_id: str, at_ms: int = 0) -> int:
        prefix = "{}".format(node_id) + "/"
        removed = [key for key in self.rules if key[0].startswith(prefix)]
        for key in removed:
            self.rules.pop(key, None)
        self.remove_calls.append(
            {"session_key": "node:{}".format(node_id), "kind": "*", "rule_id": "*", "at_ms": int(at_ms), "existed": bool(removed)}
        )
        return len(removed)

    def get(self, session_key: str, kind: str, rule_id: Any) -> Optional[Dict[str, Any]]:
        return self.rules.get(self.key(session_key, kind, rule_id))

    def rules_for(self, session_key: str, kind: Optional[str] = None) -> List[Dict[str, Any]]:
        result = [
            instance
            for (session, rule_kind, _rule_id), instance in self.rules.items()
            if session == session_key and (kind is None or rule_kind == str(kind).upper())
        ]
        return sorted(result, key=lambda item: (item["kind"], item["rule_id"]))

    def count(self, session_key: Optional[str] = None) -> int:
        if session_key is None:
            return len(self.rules)
        return sum(1 for key in self.rules if key[0] == session_key)

    def duplicate_instances(self) -> List[Tuple[str, str, str]]:
        """Return keys that have more than one stored instance (always empty)."""
        seen: Dict[Tuple[str, str, str], int] = {}
        for key in self.rules:
            seen[key] = seen.get(key, 0) + 1
        return [key for key, count in seen.items() if count > 1]


class PacketPipeline:
    """Minimal PDR/FAR/QER forwarding model for acceptance simulations."""

    COUNTER_KEYS = (
        "forwarded",
        "dropped_gate_closed",
        "dropped_no_pdr",
        "dropped_no_far",
        "dropped_far_action",
        "dropped_qer_closed",
    )

    def __init__(self, data_plane: DataPlane) -> None:
        self.data_plane = data_plane
        self.counters: Dict[str, int] = {key: 0 for key in self.COUNTER_KEYS}
        self.egress: List[Dict[str, Any]] = []

    def reset(self) -> None:
        self.counters = {key: 0 for key in self.COUNTER_KEYS}
        self.egress = []

    def _match_pdr(self, session_key: str, packet: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        candidates = self.data_plane.rules_for(session_key, RuleKind.PDR)
        best: Optional[Dict[str, Any]] = None
        best_precedence: Optional[int] = None
        for instance in candidates:
            spec = instance["spec"]
            expected_ue = spec.get("ue_ip_address") or spec.get("ue_ip")
            if expected_ue and packet.get("ue_ip") and str(expected_ue) != str(packet["ue_ip"]):
                continue
            expected_teid = spec.get("teid") or spec.get("teid_id")
            if expected_teid and packet.get("teid") is not None:
                if normalize_teid(expected_teid) != normalize_teid(packet["teid"]):
                    continue
            explicit_direction = spec.get("direction")
            inferred_direction = direction_for_interface(spec.get("source_interface"))
            wanted_direction = str(explicit_direction).lower() if explicit_direction else inferred_direction
            if wanted_direction and packet.get("direction"):
                if wanted_direction != str(packet["direction"]).lower():
                    continue
            try:
                precedence = int(spec.get("precedence", 100) or 100)
            except (TypeError, ValueError):
                precedence = 100
            if best is None or best_precedence is None or precedence < best_precedence:
                best = instance
                best_precedence = precedence
        return best

    def process(self, session_key: str, packet: Dict[str, Any], gate_open: bool, at_ms: int = 0) -> Dict[str, Any]:
        packet_id = packet.get("id", "")
        if not gate_open:
            self.counters["dropped_gate_closed"] += 1
            return {
                "outcome": "GATED_DROP",
                "packet_id": packet_id,
                "session_key": session_key,
                "at_ms": at_ms,
                "reason": "traffic gate closed for incomplete/unverified session",
            }

        pdr_instance = self._match_pdr(session_key, packet)
        if pdr_instance is None:
            self.counters["dropped_no_pdr"] += 1
            return {"outcome": "NO_PDR_DROP", "packet_id": packet_id, "session_key": session_key, "at_ms": at_ms}

        pdr_spec = pdr_instance["spec"]
        far_id = pdr_spec.get("far_id") or pdr_spec.get("farId")
        far_instance = (
            self.data_plane.get(session_key, RuleKind.FAR, far_id) if far_id else None
        )
        if far_instance is None:
            self.counters["dropped_no_far"] += 1
            return {
                "outcome": "NO_FAR_DROP",
                "packet_id": packet_id,
                "session_key": session_key,
                "pdr_id": pdr_instance["rule_id"],
                "far_id": far_id,
                "at_ms": at_ms,
            }

        far_spec = far_instance["spec"]
        apply_action = str(far_spec.get("apply_action", "FORWARD")).strip().upper()
        if apply_action in FAR_DROP_ACTIONS:
            self.counters["dropped_far_action"] += 1
            return {
                "outcome": "FAR_DROP",
                "packet_id": packet_id,
                "session_key": session_key,
                "far_id": far_instance["rule_id"],
                "apply_action": apply_action,
                "at_ms": at_ms,
            }

        qer_id = pdr_spec.get("qer_id") or pdr_spec.get("qerId")
        if qer_id:
            qer_instance = self.data_plane.get(session_key, RuleKind.QER, qer_id)
            if qer_instance is not None:
                gate_status = str(qer_instance["spec"].get("gate_status", "OPEN")).strip().upper()
                if gate_status in QER_CLOSED_STATES:
                    self.counters["dropped_qer_closed"] += 1
                    return {
                        "outcome": "QER_GATE_DROP",
                        "packet_id": packet_id,
                        "session_key": session_key,
                        "qer_id": qer_id,
                        "at_ms": at_ms,
                    }

        tunnel = (
            far_spec.get("tunnel_id")
            or far_spec.get("outer_teid")
            or far_spec.get("tunnel")
            or "far:{}".format(far_instance["rule_id"])
        )
        if isinstance(tunnel, int):
            tunnel = "0x{:x}".format(tunnel)
        record = {
            "outcome": "FORWARDED",
            "packet_id": packet_id,
            "session_key": session_key,
            "at_ms": at_ms,
            "pdr_id": pdr_instance["rule_id"],
            "far_id": far_instance["rule_id"],
            "qer_id": qer_id,
            "tunnel_id": str(tunnel),
            "egress_interface": far_spec.get("destination_interface", ""),
            "direction": packet.get("direction", ""),
        }
        self.counters["forwarded"] += 1
        self.egress.append(record)
        return record

    def inject(
        self,
        session_key: str,
        packets: List[Dict[str, Any]],
        gate_open: bool,
        at_ms: int = 0,
    ) -> List[Dict[str, Any]]:
        return [self.process(session_key, packet, gate_open, at_ms=at_ms) for packet in packets]


def make_packets(
    count: int,
    ue_ip: str,
    teid: Any,
    direction: str = "uplink",
    id_prefix: str = "pkt",
) -> List[Dict[str, Any]]:
    """Build a deterministic burst of modeled packets for a flow."""
    packets: List[Dict[str, Any]] = []
    for index in range(count):
        packets.append(
            {
                "id": "{}-{:04d}".format(id_prefix, index),
                "ue_ip": ue_ip,
                "teid": teid,
                "direction": direction,
                "bytes": 1200,
            }
        )
    return packets
