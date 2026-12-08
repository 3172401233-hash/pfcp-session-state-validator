"""Deterministic offline acceptance simulator for PFCP state recovery.

This module reproduces the three acceptance simulations described by the
requirement -- partial response, duplicate session and node restart -- on a
virtual clock with an in-memory UPF forwarding model.  It verifies the safety
contracts directly:

* an incomplete session forwards zero business packets while its gate is closed;
* association/restart recovery makes the first correctly-tunnelled packet
  available within 2000 ms;
* duplicate session delivery and plan replay never create duplicate rules;
* a node restart flushes stale state and the rebuilt plane uses the desired
  tunnels (never the old/wrong tunnel);
* post-recovery throughput matches the pre-incident baseline.

No network sockets are used; every action is a planned, dry-run effect applied
to local model state.
"""

import argparse
import json
import sys
from typing import Any, Dict, List, Optional

from .engine import PFCPStateEngine, as_list, int_value, load_scenario_file, text_value
from .models import (
    GATE_OPEN_DURATION_MS,
    RuleKind,
    SLA_FIRST_PACKET_LIMIT_MS,
    step_duration_ms,
)
from .traffic import DataPlane, PacketPipeline, make_packets


class Clock:
    """Simple monotonic virtual clock in milliseconds."""

    def __init__(self, now_ms: int = 0) -> None:
        self.now_ms = int(now_ms)

    def advance(self, milliseconds: int) -> int:
        self.now_ms += max(0, int(milliseconds))
        return self.now_ms


class CheckList:
    def __init__(self) -> None:
        self.items: List[Dict[str, Any]] = []

    def add(self, check_id: str, description: str, passed: bool, detail: Any = "") -> bool:
        self.items.append(
            {
                "id": check_id,
                "description": description,
                "passed": bool(passed),
                "detail": detail if isinstance(detail, (str, int, float, bool, type(None))) else json.loads(
                    json.dumps(detail, ensure_ascii=False, default=str)
                ),
            }
        )
        return bool(passed)

    @property
    def passed(self) -> bool:
        return all(item["passed"] for item in self.items)


RULE_FIELDS = (
    (RuleKind.PDR, "pdr"),
    (RuleKind.FAR, "far"),
    (RuleKind.QER, "qer"),
)


def rule_identity(spec: Dict[str, Any], kind: str) -> str:
    return text_value(
        spec.get("rule_id")
        or spec.get("ruleId")
        or spec.get("{}_{}".format(kind.lower(), "id"))
        or spec.get("id")
    )


def find_desired_spec(raw_session: Dict[str, Any], kind: str, rule_id: str) -> Dict[str, Any]:
    field_name = dict(RULE_FIELDS)[kind]
    for spec in as_list(raw_session.get(field_name)):
        if isinstance(spec, dict) and rule_identity(spec, kind) == str(rule_id):
            return spec
    return {}


def install_session_desired(
    data_plane: DataPlane,
    session_key: str,
    raw_session: Dict[str, Any],
    at_ms: int,
) -> int:
    count = 0
    for kind, field_name in RULE_FIELDS:
        for spec in as_list(raw_session.get(field_name)):
            if not isinstance(spec, dict):
                continue
            rule_id = rule_identity(spec, kind)
            if not rule_id:
                continue
            version = int_value(spec.get("version", spec.get("revision", 1)), 1) or 1
            data_plane.install(
                session_key,
                kind,
                rule_id,
                spec=spec,
                version=version,
                at_ms=at_ms,
                idem_key="{}:{}:{}:v{}".format(session_key, kind, rule_id, version),
            )
            count += 1
    return count


def verify_session(
    data_plane: DataPlane,
    evaluations_by_key: Dict[str, Dict[str, Any]],
    session_key: str,
) -> Dict[str, Any]:
    evaluation = evaluations_by_key.get(session_key, {})
    result: Dict[str, Any] = {
        "passed": True,
        "missing_rules": [],
        "version_mismatch": [],
        "unresolved_references": [],
    }
    for rule in evaluation.get("rules", []):
        kind = rule["kind"]
        rule_id = rule["rule_id"]
        desired_version = rule.get("desired_version", 1)
        instance = data_plane.get(session_key, kind, rule_id)
        if instance is None:
            result["passed"] = False
            result["missing_rules"].append("{}:{}".format(kind, rule_id))
            continue
        if instance["version"] < desired_version:
            result["passed"] = False
            result["version_mismatch"].append(
                {
                    "rule": "{}:{}".format(kind, rule_id),
                    "current_version": instance["version"],
                    "desired_version": desired_version,
                }
            )
        if kind == RuleKind.PDR:
            spec = instance["spec"]
            references = (
                (
                    RuleKind.FAR,
                    [spec.get("far_id"), spec.get("farId")]
                    + list(as_list(spec.get("far_ids"))),
                ),
                (
                    RuleKind.QER,
                    [spec.get("qer_id"), spec.get("qerId")]
                    + list(as_list(spec.get("qer_ids")))
                    + list(as_list(spec.get("qer_refs"))),
                ),
            )
            for dependency_kind, raw_ids in references:
                for raw_id in raw_ids:
                    dependency_id = text_value(raw_id)
                    if dependency_id and data_plane.get(session_key, dependency_kind, dependency_id) is None:
                        result["passed"] = False
                        result["unresolved_references"].append(
                            {
                                "pdr_id": rule_id,
                                "dependency_kind": dependency_kind,
                                "rule_id": dependency_id,
                            }
                        )
    return result


def execute_plan(
    data_plane: DataPlane,
    engine: PFCPStateEngine,
    gate_state: Dict[str, bool],
    clock: Clock,
) -> Dict[str, Any]:
    """Apply the report's recovery order to the model data plane on the clock."""
    evaluations_by_key = {
        evaluation["session_key"]: evaluation for evaluation in engine.evaluations
    }
    timeline: List[Dict[str, Any]] = []
    gate_opened_at: Dict[str, int] = {}

    for action in engine.recovery_order:
        action_type = action.get("action", "")
        duration = step_duration_ms(action_type, engine.policy)
        started_at = clock.now_ms
        clock.advance(duration)
        ended_at = clock.now_ms
        node_id = action.get("node_id", "")
        session_id = action.get("session_id", "")
        session_key = "{}/{}".format(node_id, session_id) if session_id else ""
        effect: Dict[str, Any] = {"applied": True, "detail": ""}

        if action_type == "ENSURE_ASSOCIATION":
            association_id = action.get("parameters", {}).get("association_id", "")
            effect["detail"] = "association {} state ensured UP (mode={})".format(
                association_id, action.get("mode", "")
            )
        elif action_type in {
            "INSTALL_QER",
            "UPDATE_QER",
            "INSTALL_FAR",
            "UPDATE_FAR",
            "INSTALL_PDR",
            "UPDATE_PDR",
        }:
            raw_session = engine.session_by_key.get(session_key, {})
            spec = find_desired_spec(raw_session, action["kind"], action["rule_id"])
            desired_version = action.get("parameters", {}).get("desired_version")
            new_instance = data_plane.install(
                session_key,
                action["kind"],
                action["rule_id"],
                spec=spec,
                version=desired_version if desired_version is not None else spec.get("version", 1),
                at_ms=ended_at,
                idem_key=action.get("parameters", {}).get(
                    "idempotency_key",
                    "{}:{}:{}".format(session_key, action["kind"], action["rule_id"]),
                ),
            )
            effect["new_instance"] = new_instance
            effect["detail"] = "{} {} {} (new_instance={})".format(
                action_type, action["kind"], action["rule_id"], new_instance
            )
        elif action_type == "DELETE_OBSOLETE_RULE":
            existed = data_plane.remove(
                session_key, action["kind"], action["rule_id"], at_ms=ended_at
            )
            effect["detail"] = "deleted obsolete {} {} (existed={})".format(
                action["kind"], action["rule_id"], existed
            )
        elif action_type == "REBUILD_SESSION":
            raw_session = engine.session_by_key.get(session_key, {})
            installed_count = install_session_desired(data_plane, session_key, raw_session, ended_at)
            effect["installed_rule_count"] = installed_count
            effect["detail"] = "full session rebuild installed {} rules".format(installed_count)
        elif action_type == "VERIFY_RULES":
            verification = verify_session(data_plane, evaluations_by_key, session_key)
            effect["verify"] = verification
            effect["detail"] = "verification passed={}".format(verification["passed"])
            if verification["passed"] and not gate_state.get(session_key, False):
                clock.advance(GATE_OPEN_DURATION_MS)
                gate_state[session_key] = True
                gate_opened_at[session_key] = clock.now_ms
                ended_at = clock.now_ms
        elif action_type == "QUARANTINE_SESSION":
            gate_state[session_key] = False
            effect["detail"] = "session quarantined; gate stays closed for manual review"
        else:
            effect["detail"] = "no data-plane effect for action {}".format(action_type)

        timeline.append(
            {
                "order": action.get("order"),
                "action_id": action.get("action_id"),
                "action": action_type,
                "session_key": session_key,
                "mode": action.get("mode"),
                "duration_ms": duration,
                "started_at_ms": started_at,
                "ended_at_ms": ended_at,
                "depends_on": action.get("depends_on", []),
                "effect": effect,
            }
        )

    return {"timeline": timeline, "gate_opened_at": gate_opened_at}


def _result(
    scenario_name: str,
    title: str,
    checks: CheckList,
    metrics: Dict[str, Any],
    first_packet_ms: Optional[int],
    timeline: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "scenario": scenario_name,
        "title": title,
        "passed": checks.passed,
        "first_packet_available_ms": first_packet_ms,
        "sla_limit_ms": SLA_FIRST_PACKET_LIMIT_MS,
        "sla_met": first_packet_ms is not None and first_packet_ms <= SLA_FIRST_PACKET_LIMIT_MS,
        "invariants": checks.items,
        "metrics": metrics,
    }
    if timeline is not None:
        result["recovery_timeline"] = timeline
    return result


# ---------------------------------------------------------------------------
# Scenario 1: control-plane accepted but a partial rule response
# ---------------------------------------------------------------------------


def build_partial_acceptance_scenario() -> Dict[str, Any]:
    return {
        "schema_version": "pfcp-acceptance-scenario/1.0",
        "description": "Partial PDR/FAR/QER response with an old active QER.",
        "node_id": "upf-acc-1",
        "association": {
            "association_id": "assoc-acc-1",
            "node_id": "upf-acc-1",
            "state": "UP",
        },
        "events": [
            {
                "type": "ASSOCIATION_RECONNECTED",
                "node_id": "upf-acc-1",
                "association_id": "assoc-acc-1",
                "restarted": False,
                "state_preserved": True,
            }
        ],
        "policy": {"max_recovery_attempts": 3},
        "sessions": [
            {
                "session_id": "sess-partial",
                "node_id": "upf-acc-1",
                "association_id": "assoc-acc-1",
                "priority": 100,
                "ue_ip_address": "10.10.0.1",
                "pdr": [
                    {
                        "rule_id": "pdr-ok",
                        "version": 1,
                        "precedence": 100,
                        "source_interface": "ACCESS",
                        "teid": "0x1111",
                        "ue_ip_address": "10.10.0.1",
                        "far_id": "far-ok",
                        "qer_id": "qer-old",
                    },
                    {
                        "rule_id": "pdr-bad",
                        "version": 1,
                        "precedence": 110,
                        "source_interface": "ACCESS",
                        "teid": "0x2222",
                        "ue_ip_address": "10.10.0.2",
                        "far_id": "far-bad",
                        "qer_id": "qer-old",
                    },
                ],
                "far": [
                    {
                        "rule_id": "far-ok",
                        "version": 1,
                        "apply_action": "FORWARD",
                        "destination_interface": "CORE",
                        "outer_header_creation": "GTP_U_IPV4",
                        "tunnel_id": "tun-partial-ok",
                        "outer_teid": "0xA1A1",
                    },
                    {
                        "rule_id": "far-bad",
                        "version": 1,
                        "apply_action": "FORWARD",
                        "destination_interface": "CORE",
                        "outer_header_creation": "GTP_U_IPV4",
                        "tunnel_id": "tun-partial-bad",
                        "outer_teid": "0xB2B2",
                    },
                ],
                "qer": [
                    {
                        "rule_id": "qer-old",
                        "version": 2,
                        "gate_status": "OPEN",
                        "maximum_bitrate_downlink": 5000000,
                    }
                ],
                "responses": [
                    {
                        "message_type": "SESSION_ESTABLISHMENT_RESPONSE",
                        "overall_cause": "REQUEST_ACCEPTED",
                        "rule_results": [
                            {"kind": "PDR", "rule_id": "pdr-ok", "cause": "REQUEST_ACCEPTED"},
                            {"kind": "FAR", "rule_id": "far-ok", "cause": "REQUEST_ACCEPTED"},
                            {"kind": "QER", "rule_id": "qer-old", "cause": "RESOURCE_LIMIT", "ok": False},
                            {"kind": "PDR", "rule_id": "pdr-bad", "cause": "TEMPORARY_FAILURE", "ok": False},
                        ],
                    }
                ],
                "observed": {
                    "qer": [
                        {
                            "rule_id": "qer-old",
                            "version": 1,
                            "active": True,
                            "gate_status": "OPEN",
                            "maximum_bitrate_downlink": 2000000,
                        }
                    ]
                },
            },
            {
                "session_id": "sess-healthy",
                "node_id": "upf-acc-1",
                "association_id": "assoc-acc-1",
                "priority": 100,
                "ue_ip_address": "10.10.0.9",
                "pdr": [
                    {
                        "rule_id": "pdr-healthy-1",
                        "version": 1,
                        "precedence": 100,
                        "source_interface": "ACCESS",
                        "teid": "0x9999",
                        "ue_ip_address": "10.10.0.9",
                        "far_id": "far-healthy-1",
                        "qer_id": "qer-healthy-1",
                    }
                ],
                "far": [
                    {
                        "rule_id": "far-healthy-1",
                        "version": 1,
                        "apply_action": "FORWARD",
                        "destination_interface": "CORE",
                        "tunnel_id": "tun-healthy",
                        "outer_teid": "0x9F9F",
                    }
                ],
                "qer": [
                    {"rule_id": "qer-healthy-1", "version": 1, "gate_status": "OPEN"}
                ],
                "responses": [
                    {
                        "message_type": "SESSION_ESTABLISHMENT_RESPONSE",
                        "overall_cause": "REQUEST_ACCEPTED",
                        "rule_results": [
                            {"kind": "PDR", "rule_id": "pdr-healthy-1", "cause": "REQUEST_ACCEPTED"},
                            {"kind": "FAR", "rule_id": "far-healthy-1", "cause": "REQUEST_ACCEPTED"},
                            {"kind": "QER", "rule_id": "qer-healthy-1", "cause": "REQUEST_ACCEPTED"},
                        ],
                    }
                ],
            },
        ],
        "acceptance": {"name": "partial_response", "incident_window_ms": 200, "burst_packets": 20},
    }


def run_partial_scenario(scenario: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    scenario = scenario or build_partial_acceptance_scenario()
    engine = PFCPStateEngine(scenario)
    report = engine.report
    partial_key = "upf-acc-1/sess-partial"
    healthy_key = "upf-acc-1/sess-healthy"
    checks = CheckList()

    partial_eval = next(item for item in engine.evaluations if item["session_key"] == partial_key)
    healthy_eval = next(item for item in engine.evaluations if item["session_key"] == healthy_key)
    checks.add(
        "control_accepted_but_session_partial",
        "Overall REQUEST_ACCEPTED does not make the partial session healthy",
        partial_eval["establishment_accepted"] is True and partial_eval["status"] == "PARTIAL",
        {"establishment_accepted": partial_eval["establishment_accepted"], "status": partial_eval["status"]},
    )
    checks.add(
        "healthy_session_keeps_traffic",
        "The gate is session-scoped; a healthy sibling session stays allowed",
        healthy_eval["status"] == "HEALTHY" and healthy_eval["traffic_gate"]["traffic_allowed"] is True,
        healthy_eval["traffic_gate"]["decision"],
    )

    clock = Clock(0)
    data_plane = DataPlane()
    partial_raw = engine.session_by_key[partial_key]
    # Actual UPF state immediately after the partial establishment attempt.
    data_plane.install(
        partial_key, "PDR", "pdr-ok", spec=find_desired_spec(partial_raw, RuleKind.PDR, "pdr-ok"),
        version=1, at_ms=0, idem_key="{}:PDR:pdr-ok:v1".format(partial_key),
    )
    data_plane.install(
        partial_key, "FAR", "far-ok", spec=find_desired_spec(partial_raw, RuleKind.FAR, "far-ok"),
        version=1, at_ms=0, idem_key="{}:FAR:far-ok:v1".format(partial_key),
    )
    data_plane.install(
        partial_key, "QER", "qer-old",
        spec={"rule_id": "qer-old", "version": 1, "gate_status": "OPEN", "maximum_bitrate_downlink": 2000000},
        version=1, at_ms=0, idem_key="{}:QER:qer-old:v1".format(partial_key),
    )
    install_session_desired(data_plane, healthy_key, engine.session_by_key[healthy_key], 0)

    gate_state = {gate["session_key"]: gate["traffic_allowed"] for gate in report["traffic_gates"]}

    incident_pipeline = PacketPipeline(data_plane)
    incident_packets = make_packets(20, "10.10.0.1", "0x1111", "uplink", "inc-partial")
    incident_outcomes = incident_pipeline.inject(partial_key, incident_packets, gate_state[partial_key], 0)
    checks.add(
        "incomplete_session_zero_business_traffic",
        "All packets of the incomplete session are dropped at the ingress gate",
        incident_pipeline.counters["forwarded"] == 0
        and incident_pipeline.counters["dropped_gate_closed"] == 20
        and all(outcome["outcome"] == "GATED_DROP" for outcome in incident_outcomes),
        incident_pipeline.counters,
    )

    healthy_pipeline = PacketPipeline(data_plane)
    healthy_packets = make_packets(20, "10.10.0.9", "0x9999", "uplink", "inc-healthy")
    healthy_outcomes = healthy_pipeline.inject(healthy_key, healthy_packets, True, 0)
    checks.add(
        "healthy_sibling_forwards",
        "Healthy session packets traverse the correct tunnel",
        healthy_pipeline.counters["forwarded"] == 20
        and {record["tunnel_id"] for record in healthy_pipeline.egress} == {"tun-healthy"},
        healthy_pipeline.counters,
    )

    clock.advance(int(scenario.get("acceptance", {}).get("incident_window_ms", 200)))
    recovery_started_at = clock.now_ms
    execution = execute_plan(data_plane, engine, gate_state, clock)
    first_packet_ms = execution["gate_opened_at"].get(partial_key)
    measured_ttfp = None if first_packet_ms is None else first_packet_ms - recovery_started_at
    checks.add(
        "first_packet_within_2_seconds",
        "First packet of the recovered partial session is available within 2000 ms",
        measured_ttfp is not None and measured_ttfp <= SLA_FIRST_PACKET_LIMIT_MS,
        {"measured_first_packet_ms": measured_ttfp, "limit_ms": SLA_FIRST_PACKET_LIMIT_MS},
    )
    checks.add(
        "gate_reopens_only_after_verify",
        "The session gate opens only after VERIFY_RULES passes",
        gate_state[partial_key] is True
        and any(
            entry["action"] == "VERIFY_RULES" and entry["effect"].get("verify", {}).get("passed")
            for entry in execution["timeline"]
        ),
        execution["gate_opened_at"],
    )

    post_pipeline = PacketPipeline(data_plane)
    post_ok = make_packets(10, "10.10.0.1", "0x1111", "uplink", "post-ok")
    post_bad = make_packets(10, "10.10.0.2", "0x2222", "uplink", "post-bad")
    post_pipeline.inject(partial_key, post_ok, gate_state[partial_key], clock.now_ms)
    post_pipeline.inject(partial_key, post_bad, gate_state[partial_key], clock.now_ms)
    tunnel_by_packet = {record["packet_id"]: record["tunnel_id"] for record in post_pipeline.egress}
    ok_tunnel_ok = all(tunnel_by_packet["post-ok-{:04d}".format(i)] == "tun-partial-ok" for i in range(10))
    bad_tunnel_ok = all(tunnel_by_packet["post-bad-{:04d}".format(i)] == "tun-partial-bad" for i in range(10))
    checks.add(
        "post_recovery_all_packets_forwarded",
        "Both PDR flows forward after reconciliation",
        post_pipeline.counters["forwarded"] == 20 and post_pipeline.counters["dropped_gate_closed"] == 0,
        post_pipeline.counters,
    )
    checks.add(
        "traffic_uses_correct_tunnels",
        "pdr-ok uses tun-partial-ok and pdr-bad uses tun-partial-bad",
        ok_tunnel_ok and bad_tunnel_ok
        and {record["tunnel_id"] for record in post_pipeline.egress}
        == {"tun-partial-ok", "tun-partial-bad"},
        sorted({record["tunnel_id"] for record in post_pipeline.egress}),
    )
    checks.add(
        "rule_inventory_exact_and_unique",
        "The rebuilt plane contains exactly the five desired rules with no duplicates",
        data_plane.count(partial_key) == 5 and data_plane.duplicate_instances() == [],
        [
            "{}:{}:v{}".format(item["kind"], item["rule_id"], item["version"])
            for item in data_plane.rules_for(partial_key)
        ],
    )

    count_before_rerun = data_plane.count(partial_key)
    rerun_clock = Clock(clock.now_ms)
    execute_plan(data_plane, engine, gate_state, rerun_clock)
    duplicate_calls = sum(1 for call in data_plane.install_calls if call["duplicate_idempotent_call"])
    checks.add(
        "recovery_replay_is_idempotent",
        "Re-executing the plan reuses idempotency keys and adds no rule instances",
        data_plane.count(partial_key) == count_before_rerun
        and data_plane.duplicate_instances() == []
        and duplicate_calls >= 3,
        {"rule_count": data_plane.count(partial_key), "duplicate_idempotent_calls": duplicate_calls},
    )

    sla_entry = next(
        entry for entry in report["recovery_sla"]["per_session"] if entry["session_key"] == partial_key
    )
    checks.add(
        "sla_estimate_matches_contract",
        "The offline critical-path estimate is within the 2 s limit",
        sla_entry["sla_met"] is True and (sla_entry["estimated_first_packet_ms"] or 0) <= SLA_FIRST_PACKET_LIMIT_MS,
        {"estimated_first_packet_ms": sla_entry["estimated_first_packet_ms"], "critical_path": sla_entry["critical_path"]},
    )

    metrics = {
        "incident_counters": incident_pipeline.counters,
        "healthy_counters": healthy_pipeline.counters,
        "post_recovery_counters": post_pipeline.counters,
        "measured_first_packet_ms": measured_ttfp,
        "estimated_first_packet_ms": sla_entry["estimated_first_packet_ms"],
        "rule_count_after_recovery": data_plane.count(partial_key),
        "duplicate_rule_instances": len(data_plane.duplicate_instances()),
        "duplicate_idempotent_calls": duplicate_calls,
        "recovery_action_count": len(execution["timeline"]),
    }
    return _result(
        AcceptanceScenarioName.PARTIAL_RESPONSE,
        "Partial response: control accepted, user plane incomplete",
        checks,
        metrics,
        measured_ttfp,
        timeline=execution["timeline"],
    )


class AcceptanceScenarioName:
    PARTIAL_RESPONSE = "partial_response"
    DUPLICATE_SESSION = "duplicate_session"
    NODE_RESTART = "node_restart"


# ---------------------------------------------------------------------------
# Scenario 2: duplicate session delivery / duplicate Session Establishment
# ---------------------------------------------------------------------------


def build_duplicate_acceptance_scenario() -> Dict[str, Any]:
    session = {
        "session_id": "sess-dup",
        "node_id": "upf-dup",
        "association_id": "assoc-dup",
        "priority": 100,
        "ue_ip_address": "10.20.0.1",
        "pdr": [
            {
                "rule_id": "pdr-dup-1",
                "version": 1,
                "precedence": 100,
                "source_interface": "ACCESS",
                "teid": "0xDD01",
                "ue_ip_address": "10.20.0.1",
                "far_id": "far-dup-1",
                "qer_id": "qer-dup-1",
            }
        ],
        "far": [
            {
                "rule_id": "far-dup-1",
                "version": 1,
                "apply_action": "FORWARD",
                "destination_interface": "CORE",
                "outer_header_creation": "GTP_U_IPV4",
                "tunnel_id": "tun-dup-core",
                "outer_teid": "0xDD0F",
            }
        ],
        "qer": [{"rule_id": "qer-dup-1", "version": 1, "gate_status": "OPEN"}],
        "responses": [
            {
                "message_type": "SESSION_ESTABLISHMENT_RESPONSE",
                "overall_cause": "REQUEST_ACCEPTED",
                "rule_results": [
                    {"kind": "PDR", "rule_id": "pdr-dup-1", "cause": "REQUEST_ACCEPTED"},
                    {"kind": "PDR", "rule_id": "pdr-dup-1", "cause": "REQUEST_ACCEPTED"},
                    {"kind": "FAR", "rule_id": "far-dup-1", "cause": "REQUEST_ACCEPTED"},
                    {"kind": "QER", "rule_id": "qer-dup-1", "cause": "REQUEST_ACCEPTED"},
                ],
            }
        ],
    }
    duplicate_copy = json.loads(json.dumps(session))
    duplicate_copy["responses"] = [
        {
            "message_type": "SESSION_ESTABLISHMENT_RESPONSE",
            "overall_cause": "REQUEST_ACCEPTED",
            "duplicate_delivery": True,
            "rule_results": [
                {"kind": "PDR", "rule_id": "pdr-dup-1", "cause": "REQUEST_ACCEPTED"},
                {"kind": "FAR", "rule_id": "far-dup-1", "cause": "REQUEST_ACCEPTED"},
                {"kind": "QER", "rule_id": "qer-dup-1", "cause": "REQUEST_ACCEPTED"},
            ],
        }
    ]
    return {
        "schema_version": "pfcp-acceptance-scenario/1.0",
        "description": "Same PFCP session delivered twice with repeated rule results.",
        "node_id": "upf-dup",
        "association": {"association_id": "assoc-dup", "node_id": "upf-dup", "state": "UP"},
        "policy": {"max_recovery_attempts": 3},
        "sessions": [session, duplicate_copy],
        "acceptance": {"name": "duplicate_session", "burst_packets": 30, "window_ms": 200},
    }


def run_duplicate_scenario(scenario: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    scenario = scenario or build_duplicate_acceptance_scenario()
    engine = PFCPStateEngine(scenario)
    report = engine.report
    session_key = "upf-dup/sess-dup"
    checks = CheckList()

    checks.add(
        "duplicate_records_merge_to_one_session",
        "Two records with the same node/session identity produce one canonical session",
        report["summary"]["session_count"] == 1
        and len(report["sessions"]) == 1
        and len(report["duplicate_sessions"]) == 1
        and report["duplicate_sessions"][0]["duplicate_record_count"] == 2
        and report["duplicate_sessions"][0]["resolution"] == "MERGED_IDEMPOTENT",
        report["duplicate_sessions"],
    )
    action_ids = [action["action_id"] for action in report["recovery_order"]]
    rule_ids = [rule["rule_id"] for rule in report["sessions"][0]["rules"]]
    checks.add(
        "report_has_unique_rule_and_action_identities",
        "Merged report contains no duplicate rule entries or action ids",
        len(rule_ids) == len(set(rule_ids)) and len(action_ids) == len(set(action_ids)),
        {"rule_ids": rule_ids, "action_ids": action_ids},
    )
    checks.add(
        "merged_session_is_healthy",
        "Repeated accepted results fold idempotently to INSTALLED",
        report["sessions"][0]["status"] == "HEALTHY"
        and report["sessions"][0]["traffic_gate"]["traffic_allowed"] is True
        and report["sessions"][0]["repeated_rule_result_count"] >= 1,
        {
            "status": report["sessions"][0]["status"],
            "repeated_rule_result_count": report["sessions"][0]["repeated_rule_result_count"],
        },
    )

    data_plane = DataPlane()
    clock = Clock(0)
    # Model two independent Session Establishment deliveries for the same session.
    for delivery_index, record in enumerate(scenario["sessions"]):
        for kind, field_name in RULE_FIELDS:
            for spec in as_list(record.get(field_name)):
                rule_id = rule_identity(spec, kind)
                version = int_value(spec.get("version", 1), 1) or 1
                data_plane.install(
                    session_key,
                    kind,
                    rule_id,
                    spec=spec,
                    version=version,
                    at_ms=clock.now_ms,
                    idem_key="{}:{}:{}:v{}".format(session_key, kind, rule_id, version),
                )
        clock.advance(10)

    duplicate_calls = sum(1 for call in data_plane.install_calls if call["duplicate_idempotent_call"])
    checks.add(
        "duplicate_delivery_creates_no_duplicate_rules",
        "Six install calls for three rules collapse to exactly three unique instances",
        data_plane.count(session_key) == 3
        and data_plane.duplicate_instances() == []
        and len(data_plane.install_calls) == 6
        and duplicate_calls == 3,
        {
            "rule_count": data_plane.count(session_key),
            "install_calls": len(data_plane.install_calls),
            "duplicate_idempotent_calls": duplicate_calls,
        },
    )

    pipeline = PacketPipeline(data_plane)
    packets = make_packets(30, "10.20.0.1", "0xDD01", "uplink", "dup")
    pipeline.inject(session_key, packets, True, clock.now_ms)
    checks.add(
        "duplicate_session_traffic_on_correct_tunnel",
        "All 30 packets forward once through tun-dup-core (no duplicate processing)",
        pipeline.counters["forwarded"] == 30
        and {record["tunnel_id"] for record in pipeline.egress} == {"tun-dup-core"}
        and len(pipeline.egress) == 30,
        pipeline.counters,
    )

    baseline_plane = DataPlane()
    install_session_desired(baseline_plane, session_key, scenario["sessions"][0], 0)
    baseline_pipeline = PacketPipeline(baseline_plane)
    baseline_pipeline.inject(
        session_key, make_packets(30, "10.20.0.1", "0xDD01", "uplink", "base"), True, 0
    )
    forwarded = pipeline.counters["forwarded"]
    baseline_forwarded = baseline_pipeline.counters["forwarded"]
    throughput_ratio = forwarded / max(1, baseline_forwarded)
    checks.add(
        "no_throughput_degradation_from_duplicate_handling",
        "Forwarding count/rate equals the single-delivery baseline (ratio >= 0.99)",
        throughput_ratio >= 0.99,
        {"recovered_forwarded": forwarded, "baseline_forwarded": baseline_forwarded, "ratio": round(throughput_ratio, 4)},
    )

    reconcile_clock = Clock(clock.now_ms)
    for _ in range(2):
        install_session_desired(data_plane, session_key, engine.session_by_key[session_key], reconcile_clock.now_ms)
        reconcile_clock.advance(120)
        verify_session(data_plane, {item["session_key"]: item for item in engine.evaluations}, session_key)
    checks.add(
        "repeated_reconciliation_stable",
        "Two extra reconciliation passes keep the exact rule inventory",
        data_plane.count(session_key) == 3 and data_plane.duplicate_instances() == [],
        [
            "{}:{}:v{}".format(item["kind"], item["rule_id"], item["version"])
            for item in data_plane.rules_for(session_key)
        ],
    )

    metrics = {
        "canonical_session_count": report["summary"]["session_count"],
        "duplicate_record_count": report["duplicate_sessions"][0]["duplicate_record_count"],
        "install_calls": len(data_plane.install_calls),
        "duplicate_idempotent_calls": duplicate_calls,
        "rule_count": data_plane.count(session_key),
        "duplicate_rule_instances": len(data_plane.duplicate_instances()),
        "forwarded_packets": forwarded,
        "baseline_forwarded_packets": baseline_forwarded,
        "throughput_ratio": round(throughput_ratio, 4),
    }
    return _result(
        AcceptanceScenarioName.DUPLICATE_SESSION,
        "Duplicate session: repeated delivery stays idempotent",
        checks,
        metrics,
        0,
    )


# ---------------------------------------------------------------------------
# Scenario 3: node/PFCP restart with stale session restoration risk
# ---------------------------------------------------------------------------


def build_restart_acceptance_scenario() -> Dict[str, Any]:
    return {
        "schema_version": "pfcp-acceptance-scenario/1.0",
        "description": "PFCP node restart with restart counter change and state loss.",
        "node_id": "upf-restart",
        "association": {
            "association_id": "assoc-restart",
            "node_id": "upf-restart",
            "state": "UP",
            "restart_counter": 2,
            "previous_restart_counter": 1,
            "state_preserved": False,
        },
        "events": [
            {
                "type": "PFCP_NODE_RESTART",
                "node_id": "upf-restart",
                "association_id": "assoc-restart",
                "restarted": True,
                "restart_counter": 2,
                "previous_restart_counter": 1,
                "state_preserved": False,
            }
        ],
        "policy": {"max_recovery_attempts": 3},
        "sessions": [
            {
                "session_id": "sess-restart",
                "node_id": "upf-restart",
                "association_id": "assoc-restart",
                "priority": 100,
                "ue_ip_address": "10.40.50.60",
                "pdr": [
                    {
                        "rule_id": "pdr-1",
                        "version": 1,
                        "precedence": 100,
                        "source_interface": "ACCESS",
                        "teid": "0x77AA0001",
                        "ue_ip_address": "10.40.50.60",
                        "far_id": "far-bj-001",
                        "qer_id": "qer-bj-5qi-6",
                    }
                ],
                "far": [
                    {
                        "rule_id": "far-bj-001",
                        "version": 1,
                        "apply_action": "FORWARD",
                        "destination_interface": "CORE",
                        "outer_header_creation": "GTP_U_IPV4",
                        "tunnel_id": "tun-bj-correct",
                        "outer_teid": "0x77BB0001",
                    }
                ],
                "qer": [
                    {
                        "rule_id": "qer-bj-5qi-6",
                        "version": 2,
                        "gate_status": "OPEN",
                        "qos_flow_id": 6,
                        "maximum_bitrate_uplink": 800000,
                        "maximum_bitrate_downlink": 4000000,
                    }
                ],
                "responses": [
                    {
                        "message_type": "SESSION_ESTABLISHMENT_RESPONSE",
                        "overall_cause": "REQUEST_ACCEPTED",
                        "rule_results": [
                            {"kind": "PDR", "rule_id": "pdr-1", "cause": "REQUEST_ACCEPTED"},
                            {"kind": "FAR", "rule_id": "far-bj-001", "cause": "REQUEST_ACCEPTED"},
                            {"kind": "QER", "rule_id": "qer-bj-5qi-6", "cause": "REQUEST_ACCEPTED", "version": 2},
                        ],
                    }
                ],
            }
        ],
        "acceptance": {
            "name": "node_restart",
            "burst_packets": 40,
            "window_ms": 200,
            "forbidden_tunnels": ["tun-stale-wrong", "tun-old-restored"],
        },
    }


def run_restart_scenario(scenario: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    scenario = scenario or build_restart_acceptance_scenario()
    engine = PFCPStateEngine(scenario)
    report = engine.report
    session_key = "upf-restart/sess-restart"
    forbidden = list(scenario.get("acceptance", {}).get("forbidden_tunnels", []))
    checks = CheckList()

    association = report["associations"][0]
    session_report = report["sessions"][0]
    gate = report["traffic_gates"][0]
    checks.add(
        "restart_classified_rebuild_required",
        "Counter change + state loss + PFCP_NODE_RESTART must be REBUILD_REQUIRED",
        association["restart_classification"] == "REBUILD_REQUIRED"
        and session_report["status"] == "REBUILD_REQUIRED"
        and session_report["restart_classification"] == "REBUILD_REQUIRED",
        {"association": association["restart_classification"], "session": session_report["status"]},
    )
    checks.add(
        "old_session_gate_closed",
        "The stale session is gated closed and must not carry traffic on old tunnels",
        gate["traffic_allowed"] is False
        and gate["decision"] == "DROP_ALL"
        and "REBUILD_REQUIRED" in gate["reason_codes"],
        gate["reason_codes"],
    )
    planned_actions = [action["action"] for action in report["recovery_order"]]
    checks.add(
        "recovery_uses_full_rebuild",
        "Recovery is ENSURE_ASSOCIATION -> REBUILD_SESSION -> VERIFY_RULES, no scattered INSTALL_*",
        planned_actions == ["ENSURE_ASSOCIATION", "REBUILD_SESSION", "VERIFY_RULES"],
        planned_actions,
    )

    clock = Clock(0)
    data_plane = DataPlane()
    install_session_desired(data_plane, session_key, engine.session_by_key[session_key], 0)

    baseline_pipeline = PacketPipeline(data_plane)
    baseline_pipeline.inject(
        session_key, make_packets(40, "10.40.50.60", "0x77AA0001", "uplink", "base"), True, 0
    )
    baseline_tunnels = {record["tunnel_id"] for record in baseline_pipeline.egress}
    checks.add(
        "baseline_healthy_on_correct_tunnel",
        "Pre-restart baseline forwards 40 packets via tun-bj-correct",
        baseline_pipeline.counters["forwarded"] == 40 and baseline_tunnels == {"tun-bj-correct"},
        baseline_pipeline.counters,
    )

    flushed_rules = data_plane.flush_node("upf-restart", clock.now_ms)
    checks.add(
        "node_restart_flushes_user_plane",
        "The restarted UPF data plane starts empty; old rules/tunnels are not retained",
        flushed_rules == 3 and data_plane.count(session_key) == 0,
        {"flushed": flushed_rules, "remaining": data_plane.count(session_key)},
    )

    gate_state = {session_key: False}
    outage_pipeline = PacketPipeline(data_plane)
    outage_pipeline.inject(
        session_key,
        make_packets(40, "10.40.50.60", "0x77AA0001", "uplink", "outage"),
        False,
        clock.now_ms,
    )
    checks.add(
        "outage_window_zero_forward",
        "During restart/rebuild the session carries zero business traffic",
        outage_pipeline.counters["forwarded"] == 0
        and outage_pipeline.counters["dropped_gate_closed"] == 40
        and outage_pipeline.egress == [],
        outage_pipeline.counters,
    )
    checks.add(
        "no_stale_tunnel_egress_before_rebuild",
        "No packet egresses on any old/wrong tunnel while the plane is empty",
        not any(record["tunnel_id"] in forbidden for record in outage_pipeline.egress),
        [record["tunnel_id"] for record in outage_pipeline.egress],
    )

    recovery_started_at = clock.now_ms
    execution = execute_plan(data_plane, engine, gate_state, clock)
    first_packet_ms = execution["gate_opened_at"].get(session_key)
    measured_ttfp = None if first_packet_ms is None else first_packet_ms - recovery_started_at
    verify_entry = next(
        (entry["effect"].get("verify") for entry in execution["timeline"] if entry["action"] == "VERIFY_RULES"),
        None,
    )
    checks.add(
        "first_packet_within_2_seconds",
        "First packet after association/node recovery is available within 2000 ms",
        measured_ttfp is not None and measured_ttfp <= SLA_FIRST_PACKET_LIMIT_MS,
        {"measured_first_packet_ms": measured_ttfp, "limit_ms": SLA_FIRST_PACKET_LIMIT_MS},
    )
    checks.add(
        "rebuild_restores_exact_rule_set",
        "Full rebuild installs exactly PDR/FAR/QER with references verified",
        data_plane.count(session_key) == 3
        and data_plane.duplicate_instances() == []
        and bool(verify_entry and verify_entry.get("passed")),
        {"rule_count": data_plane.count(session_key), "verify": verify_entry},
    )

    post_pipeline = PacketPipeline(data_plane)
    post_pipeline.inject(
        session_key,
        make_packets(40, "10.40.50.60", "0x77AA0001", "uplink", "post"),
        gate_state[session_key],
        clock.now_ms,
    )
    post_tunnels = {record["tunnel_id"] for record in post_pipeline.egress}
    checks.add(
        "post_recovery_traffic_on_desired_tunnel",
        "All 40 packets forward via the desired tun-bj-correct after rebuild",
        post_pipeline.counters["forwarded"] == 40 and post_tunnels == {"tun-bj-correct"},
        post_pipeline.counters,
    )
    all_used_tunnels = baseline_tunnels | {record["tunnel_id"] for record in outage_pipeline.egress} | post_tunnels
    checks.add(
        "forbidden_wrong_tunnel_never_used",
        "The erroneously-restored old/wrong tunnel is never selected",
        not (all_used_tunnels & set(forbidden)),
        {"used_tunnels": sorted(all_used_tunnels), "forbidden": forbidden},
    )
    throughput_ratio = post_pipeline.counters["forwarded"] / max(1, baseline_pipeline.counters["forwarded"])
    checks.add(
        "throughput_restored_without_significant_drop",
        "Post-recovery forwarding equals baseline (ratio >= 0.95)",
        throughput_ratio >= 0.95,
        {
            "post_forwarded": post_pipeline.counters["forwarded"],
            "baseline_forwarded": baseline_pipeline.counters["forwarded"],
            "ratio": round(throughput_ratio, 4),
        },
    )

    count_before_rerun = data_plane.count(session_key)
    execute_plan(data_plane, engine, gate_state, Clock(clock.now_ms))
    checks.add(
        "rebuild_replay_no_duplicate_rules",
        "Re-running the rebuild plan is idempotent and keeps three rule instances",
        data_plane.count(session_key) == count_before_rerun
        and data_plane.duplicate_instances() == [],
        {"rule_count": data_plane.count(session_key)},
    )

    sla_entry = next(
        entry for entry in report["recovery_sla"]["per_session"] if entry["session_key"] == session_key
    )
    checks.add(
        "sla_estimate_within_limit",
        "The rebuild critical path estimate is within the 2 s contract",
        sla_entry["sla_met"] is True and (sla_entry["estimated_first_packet_ms"] or 0) <= SLA_FIRST_PACKET_LIMIT_MS,
        {"estimated_first_packet_ms": sla_entry["estimated_first_packet_ms"], "critical_path": sla_entry["critical_path"]},
    )

    metrics = {
        "baseline_counters": baseline_pipeline.counters,
        "outage_counters": outage_pipeline.counters,
        "post_recovery_counters": post_pipeline.counters,
        "flushed_rules_on_restart": flushed_rules,
        "measured_first_packet_ms": measured_ttfp,
        "estimated_first_packet_ms": sla_entry["estimated_first_packet_ms"],
        "rule_count_after_rebuild": data_plane.count(session_key),
        "duplicate_rule_instances": len(data_plane.duplicate_instances()),
        "throughput_ratio": round(throughput_ratio, 4),
        "used_tunnels": sorted(all_used_tunnels),
        "forbidden_tunnels": forbidden,
        "recovery_action_count": len(execution["timeline"]),
    }
    return _result(
        AcceptanceScenarioName.NODE_RESTART,
        "Node restart: stale sessions are not restored; full rebuild within SLA",
        checks,
        metrics,
        measured_ttfp,
        timeline=execution["timeline"],
    )


def run_acceptance_simulation() -> Dict[str, Any]:
    """Run all three acceptance simulations and aggregate their invariants."""
    scenarios = [
        run_partial_scenario(),
        run_duplicate_scenario(),
        run_restart_scenario(),
    ]
    total_checks = sum(len(scenario["invariants"]) for scenario in scenarios)
    passed_checks = sum(
        1 for scenario in scenarios for invariant in scenario["invariants"] if invariant["passed"]
    )
    first_packet_times = {
        scenario["scenario"]: scenario.get("first_packet_available_ms") for scenario in scenarios
    }
    measured_times = [value for value in first_packet_times.values() if isinstance(value, int)]
    return {
        "schema_version": "pfcp-acceptance-simulation/1.0",
        "tool": "pfcp-session-state-validator",
        "network_access": False,
        "execution": "offline deterministic virtual-clock simulation",
        "sla_limit_ms": SLA_FIRST_PACKET_LIMIT_MS,
        "scenarios": scenarios,
        "all_invariants_passed": all(scenario["passed"] for scenario in scenarios),
        "summary": {
            "scenario_count": len(scenarios),
            "invariant_checks": total_checks,
            "invariant_checks_passed": passed_checks,
            "first_packet_available_ms": first_packet_times,
            "max_measured_first_packet_ms": max(measured_times) if measured_times else 0,
            "sla_all_met": all(
                scenario.get("sla_met") for scenario in scenarios if scenario.get("first_packet_available_ms") is not None
            ),
        },
    }


def simulate_scenario(scenario: Dict[str, Any]) -> Dict[str, Any]:
    """Run the plan executor on a caller-supplied scenario JSON."""
    if not isinstance(scenario, dict):
        raise ValueError("scenario must be a JSON object")
    engine = PFCPStateEngine(scenario)
    report = engine.report
    clock = Clock(0)
    data_plane = DataPlane()
    simulation_config = scenario.get("simulation") if isinstance(scenario.get("simulation"), dict) else {}
    dataplane_config = scenario.get("dataplane") if isinstance(scenario.get("dataplane"), dict) else {}
    initial_rules = simulation_config.get("initial_rules") or dataplane_config.get("initial_rules") or []
    seeded_explicit = False
    for rule in as_list(initial_rules):
        if not isinstance(rule, dict):
            continue
        session_key = rule.get("session_key") or "{}/{}".format(rule.get("node_id", ""), rule.get("session_id", ""))
        data_plane.install(
            str(session_key),
            rule.get("kind", RuleKind.PDR),
            rule.get("rule_id"),
            spec=rule.get("spec") if isinstance(rule.get("spec"), dict) else {},
            version=rule.get("version", 1),
            at_ms=clock.now_ms,
            idem_key=rule.get("idempotency_key"),
        )
        seeded_explicit = True

    if not seeded_explicit:
        _seed_state_from_evidence(data_plane, engine, clock)

    gate_state = {gate["session_key"]: gate["traffic_allowed"] for gate in report["traffic_gates"]}
    execution = execute_plan(data_plane, engine, gate_state, clock)
    verify_results = [
        entry["effect"].get("verify")
        for entry in execution["timeline"]
        if entry["action"] == "VERIFY_RULES"
    ]
    checks = CheckList()
    checks.add(
        "plan_actions_executed",
        "Every planned action was applied to the model data plane",
        len(execution["timeline"]) == len(report["recovery_order"]),
        {"executed": len(execution["timeline"]), "planned": len(report["recovery_order"])},
    )
    for index, verification in enumerate(verify_results):
        checks.add(
            "verify_{}_passed".format(index),
            "VERIFY_RULES confirmed versions and references",
            bool(verification and verification.get("passed")),
            verification,
        )

    acceptance = scenario.get("acceptance")
    scenario_name = acceptance.get("name", "custom_scenario") if isinstance(acceptance, dict) else "custom_scenario"
    return {
        "schema_version": "pfcp-scenario-simulation/1.0",
        "scenario": scenario_name,
        "passed": checks.passed,
        "invariants": checks.items,
        "final_clock_ms": clock.now_ms,
        "data_plane_rule_count": data_plane.count(),
        "gate_state": gate_state,
        "gate_opened_at": execution["gate_opened_at"],
        "recovery_timeline": execution["timeline"],
        "report_summary": report["summary"],
    }


def _seed_state_from_evidence(data_plane: DataPlane, engine: PFCPStateEngine, clock: Clock) -> None:
    """Reconstruct the modeled current data plane from observed/accepted evidence.

    Explicit ``dataplane.initial_rules`` take precedence; this fallback keeps
    generic scenario drills realistic when only PFCP responses/observations are
    supplied.  Upserts are idempotent, so conflicting evidence never duplicates
    a rule instance.
    """
    for session in engine.session_raws:
        session_key = engine.session_key(session["node_id"], session["session_id"])
        observed = engine._collect_observed(session)
        for (kind, rule_id), entry in observed.items():
            version = int_value(
                entry.get("version", entry.get("rule_version", entry.get("installed_version"))),
                1,
            ) or 1
            data_plane.install(
                session_key,
                kind,
                rule_id,
                spec=entry if isinstance(entry, dict) else {},
                version=version,
                at_ms=clock.now_ms,
                idem_key="seed-observed::{}::{}::{}::v{}".format(session_key, kind, rule_id, version),
            )
        results, _repeated = engine._collect_rule_results(session)
        for (kind, rule_id), result in results.items():
            if not result.get("ok"):
                continue
            raw_session = engine.session_by_key.get(session_key, session)
            spec = find_desired_spec(raw_session, kind, rule_id)
            version = result.get("version") or int_value(spec.get("version"), 1) or 1
            data_plane.install(
                session_key,
                kind,
                rule_id,
                spec=spec or {"rule_id": rule_id},
                version=version,
                at_ms=clock.now_ms,
                idem_key="seed-accepted::{}::{}::{}::v{}".format(session_key, kind, rule_id, version),
            )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m pfcp_state.simulator",
        description="Run the deterministic PFCP acceptance simulation (offline, no network).",
    )
    parser.add_argument(
        "--input",
        "-i",
        default=None,
        help="Optional scenario JSON to execute with the generic plan simulator.",
    )
    parser.add_argument("--compact", action="store_true", help="Emit compact JSON.")
    return parser


def render_json(payload: Dict[str, Any], compact: bool = False) -> str:
    if compact:
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str) + "\n"
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.input:
            result = simulate_scenario(load_scenario_file(args.input))
            succeeded = bool(result.get("passed"))
        else:
            result = run_acceptance_simulation()
            succeeded = bool(result.get("all_invariants_passed"))
        sys.stdout.write(render_json(result, compact=args.compact))
        return 0 if succeeded else 1
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print("pfcp-simulator: error: {}".format(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
