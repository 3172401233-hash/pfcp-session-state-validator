"""Offline state evaluation for PFCP sessions, rules, associations and events."""

import copy
import json
from typing import Any, Dict, List, Optional, Tuple

from .models import (
    ActionType,
    RestartClassification,
    RuleKind,
    RuleStatus,
    SessionStatus,
    RuleState,
)
from .planner import build_recovery_order
from .sla import build_recovery_sla
from .traffic import TRAFFIC_POLICY, build_traffic_control_order, evaluate_gate

DEFAULT_POLICY = {
    "max_recovery_attempts": 3,
    "blacklist_on_exhausted_attempts": True,
}

ACCEPTED_CAUSES = {
    "1",
    "REQUEST_ACCEPTED",
    "ACCEPTED",
    "OK",
    "SUCCESS",
    "SUCCEEDED",
    "INSTALL_ACCEPTED",
}

REJECTED_CAUSES = {
    "2",
    "REQUEST_REJECTED",
    "REJECTED",
    "FAILED",
    "FAILURE",
    "ERROR",
    "TEMPORARY_FAILURE",
    "RESOURCE_LIMIT",
    "NO_RESOURCES",
    "RULE_NOT_FOUND",
    "SESSION_CONTEXT_NOT_FOUND",
    "INVALID_MESSAGE",
}


def as_list(value: Any) -> List[Any]:
    """Return a list for list-like input while wrapping scalar values."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return [value]


def text_value(value: Any, default: str = "") -> str:
    if value is None:
        return default
    return str(value).strip()


def upper_value(value: Any, default: str = "") -> str:
    return text_value(value, default).upper()


def int_value(value: Any, default: Optional[int] = None) -> Optional[int]:
    if value is None or value == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        try:
            return int(float(value))
        except (TypeError, ValueError):
            return default


def truthy_value(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in {"1", "true", "yes", "y", "on"}


def accepted_cause(value: Any) -> Optional[bool]:
    """Interpret common PFCP cause/status strings without claiming wire encoding."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return int(value) == 1
    normalized = upper_value(value)
    if normalized.isdigit():
        return normalized == "1"
    if normalized in ACCEPTED_CAUSES:
        return True
    if normalized in REJECTED_CAUSES:
        return False
    if "ACCEPT" in normalized or normalized.startswith("OK") or "SUCCESS" in normalized:
        return True
    if "REJECT" in normalized or "FAIL" in normalized or "ERROR" in normalized:
        return False
    return None


def normalize_event_type(value: Any) -> str:
    return upper_value(value).replace("-", "_").replace(" ", "_").replace(".", "_")


def classify_restart(association: Dict[str, Any], event: Dict[str, Any]) -> str:
    """Classify a reconnect/restart event.

    Explicit operator hints win.  A node/PFCP restart or a changed restart
    counter with lost state is conservative and requires a full session rebuild.
    A plain association reconnect with preserved session state is replayable.
    """
    explicit = upper_value(
        event.get("restart_classification")
        or event.get("recovery_mode")
        or association.get("restart_classification")
        or association.get("recovery_mode")
    )
    if explicit in {"REPLAY", "REPLAYABLE", "IDEMPOTENT_REPLAY", "RULE_REPLAY"}:
        return RestartClassification.REPLAYABLE
    if explicit in {
        "REBUILD",
        "REBUILD_REQUIRED",
        "FULL_REBUILD",
        "SESSION_REESTABLISH",
        "FULL_SESSION_ESTABLISHMENT",
    }:
        return RestartClassification.REBUILD_REQUIRED

    event_type = normalize_event_type(event.get("type") or event.get("event") or "")
    restarted = truthy_value(event.get("restarted")) or truthy_value(event.get("is_restart"))
    if not restarted and "RESTART" in event_type:
        restarted = True

    preserved_value = event.get(
        "state_preserved",
        event.get("session_state_preserved", association.get("state_preserved")),
    )
    preserved = None if preserved_value is None else truthy_value(preserved_value)

    restart_counter = int_value(
        event.get("restart_counter", event.get("restart_count")),
        association.get("restart_counter"),
    )
    previous_counter = int_value(
        event.get("previous_restart_counter", event.get("old_restart_counter")),
        association.get("previous_restart_counter"),
    )
    counter_changed = (
        restart_counter is not None
        and previous_counter is not None
        and restart_counter != previous_counter
    )

    hard_restart_type = any(
        token in event_type
        for token in (
            "NODE_RESTART",
            "PFCP_RESTART",
            "UPF_RESTART",
            "SMF_RESTART",
            "PROCESS_RESTART",
            "HARD_RESTART",
        )
    )

    if restarted:
        if preserved is False or counter_changed or hard_restart_type:
            return RestartClassification.REBUILD_REQUIRED
        if preserved is True and not counter_changed:
            return RestartClassification.REPLAYABLE
        # Unknown restart scope is unsafe: old rule state may be gone.
        return RestartClassification.REBUILD_REQUIRED

    reconnect_tokens = (
        "RECONNECT",
        "CONNECTION_RESTORED",
        "ASSOCIATION_UP",
        "ASSOCIATION_ESTABLISHED",
        "SESSION_CONNECTION",
        "CONNECTED",
    )
    if any(token in event_type for token in reconnect_tokens):
        return RestartClassification.REPLAYABLE

    return RestartClassification.NONE


def classify_association_state(association: Dict[str, Any]) -> str:
    raw = association.get("raw", {})
    state = upper_value(association.get("state"))
    restarted = truthy_value(raw.get("restarted")) or state in {
        "RESTARTED",
        "RESTART",
        "NODE_RESTART",
        "PFCP_RESTART",
    }
    counter_changed = (
        association.get("restart_counter") is not None
        and association.get("previous_restart_counter") is not None
        and association["restart_counter"] != association["previous_restart_counter"]
    )
    preserved = raw.get("state_preserved")
    if restarted or counter_changed:
        if preserved is True and not counter_changed:
            return RestartClassification.REPLAYABLE
        return RestartClassification.REBUILD_REQUIRED
    return RestartClassification.NONE


def load_scenario_file(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    if not isinstance(payload, dict):
        raise ValueError("scenario JSON root must be an object")
    return payload


def analyze_scenario(scenario: Dict[str, Any]) -> Dict[str, Any]:
    return PFCPStateEngine(scenario).report


class PFCPStateEngine:
    """Maintains normalized PFCP rule state and produces a recovery report."""

    def __init__(self, scenario: Dict[str, Any]):
        if not isinstance(scenario, dict):
            raise ValueError("scenario must be a dictionary")
        self.payload = scenario
        policy = dict(DEFAULT_POLICY)
        supplied_policy = scenario.get("policy")
        if isinstance(supplied_policy, dict):
            policy.update(supplied_policy)
        self.policy = policy
        self.warnings: List[str] = []

        self.associations: Dict[str, Dict[str, Any]] = {}
        self._add_association(scenario.get("association"), scenario.get("node_id"))
        for raw_association in as_list(scenario.get("associations")):
            if isinstance(raw_association, dict):
                self._add_association(raw_association)

        self.session_raws, self.duplicate_sessions = self._collect_session_raws()
        self.session_by_key: Dict[str, Dict[str, Any]] = {}
        for session in self.session_raws:
            if isinstance(session.get("association"), dict):
                self._add_association(session["association"], session.get("node_id"))
            key = self.session_key(session.get("node_id", "UNSPECIFIED_NODE"), session["session_id"])
            self.session_by_key[key] = session

        self.events = self._collect_events()
        self.contexts = self._build_contexts()
        self.evaluations = [self._evaluate_session(session) for session in self.session_raws]
        for evaluation in self.evaluations:
            evaluation["traffic_gate"] = evaluate_gate(evaluation)
        self.missing_rules = [
            item
            for evaluation in self.evaluations
            for item in evaluation["missing_rules"]
        ]
        self.blacklist_sessions = [
            self._blacklist_report(evaluation)
            for evaluation in self.evaluations
            if evaluation["blacklisted"]
        ]
        self.recovery_order = build_recovery_order(self)
        self.traffic_gates = [evaluation["traffic_gate"] for evaluation in self.evaluations]
        self.traffic_control = build_traffic_control_order(self.traffic_gates)
        self.recovery_sla = build_recovery_sla(self)
        self.report = self._build_report()

    @staticmethod
    def session_key(node_id: Any, session_id: Any) -> str:
        return f"{text_value(node_id, 'UNSPECIFIED_NODE')}/{text_value(session_id, 'UNKNOWN_SESSION')}"

    def _add_association(
        self,
        raw: Any,
        default_node_id: Any = None,
    ) -> Optional[str]:
        if not isinstance(raw, dict):
            return None
        node_id = text_value(
            raw.get("node_id")
            or raw.get("upf_node_id")
            or raw.get("peer_node_id")
            or raw.get("remote_node_id")
            or default_node_id,
            "UNSPECIFIED_NODE",
        )
        association_id = text_value(
            raw.get("association_id") or raw.get("id"),
            f"association-{node_id}",
        )
        state = upper_value(raw.get("state") or raw.get("status"), "UNKNOWN")
        info = {
            "association_id": association_id,
            "node_id": node_id,
            "state": state,
            "restart_counter": int_value(raw.get("restart_counter")),
            "previous_restart_counter": int_value(raw.get("previous_restart_counter")),
            "state_preserved": raw.get("state_preserved"),
            "raw": raw,
        }
        existing = self.associations.get(association_id)
        if existing is None:
            self.associations[association_id] = info
        else:
            for field_name, value in info.items():
                if field_name == "raw":
                    existing["raw"].update(raw)
                elif value not in (None, "", "UNKNOWN"):
                    existing[field_name] = value
        return association_id

    def _collect_session_raws(self) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        raw_sessions = [item for item in as_list(self.payload.get("sessions")) if isinstance(item, dict)]
        if not raw_sessions and any(
            key in self.payload for key in ("session_id", "sessionId", "pdr", "far", "qer")
        ):
            raw_sessions = [self.payload]

        sessions: List[Dict[str, Any]] = []
        for index, raw in enumerate(raw_sessions):
            session = dict(raw)
            session_id = text_value(
                session.get("session_id") or session.get("sessionId") or session.get("id"),
                f"session-{index + 1}",
            )
            session["session_id"] = session_id
            node_id = text_value(
                session.get("node_id")
                or session.get("nodeId")
                or self.payload.get("node_id")
                or self.payload.get("nodeId"),
                "",
            )
            if not node_id and isinstance(session.get("association"), dict):
                association = session["association"]
                node_id = text_value(
                    association.get("node_id")
                    or association.get("upf_node_id")
                    or association.get("peer_node_id"),
                    "",
                )
            session["node_id"] = node_id or "UNSPECIFIED_NODE"
            sessions.append(session)

        groups: Dict[str, List[Dict[str, Any]]] = {}
        order: List[str] = []
        for session in sessions:
            key = self.session_key(session["node_id"], session["session_id"])
            if key not in groups:
                groups[key] = []
                order.append(key)
            groups[key].append(session)

        canonical: List[Dict[str, Any]] = []
        duplicate_sessions: List[Dict[str, Any]] = []
        for key in order:
            records = groups[key]
            merged = self._merge_session_records(records)
            self._dedupe_desired_lists(merged)
            canonical.append(merged)
            if len(records) > 1:
                node_id, session_id = key.split("/", 1)
                duplicate_sessions.append(
                    {
                        "session_key": key,
                        "node_id": node_id,
                        "session_id": session_id,
                        "duplicate_record_count": len(records),
                        "resolution": "MERGED_IDEMPOTENT",
                        "rule_counts": {
                            kind: len(as_list(merged.get(field)))
                            for kind, field in (
                                (RuleKind.PDR, "pdr"),
                                (RuleKind.FAR, "far"),
                                (RuleKind.QER, "qer"),
                            )
                        },
                        "response_record_count": len(
                            as_list(merged.get("responses")) + as_list(merged.get("response"))
                        ),
                        "duplicate_rule_instances_prevented": sum(
                            max(0, len(records) - 1) * len(as_list(record.get(field)))
                            for record in records
                            for field in ("pdr", "far", "qer")
                        ),
                    }
                )
        return canonical, duplicate_sessions

    @staticmethod
    def _deep_merge(base: Dict[str, Any], overlay: Dict[str, Any]) -> Dict[str, Any]:
        for key, value in overlay.items():
            if isinstance(value, dict) and isinstance(base.get(key), dict):
                PFCPStateEngine._deep_merge(base[key], value)
            elif isinstance(value, list) and isinstance(base.get(key), list):
                base[key].extend(value)
            else:
                base[key] = value
        return base

    @classmethod
    def _merge_session_records(cls, records: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Merge repeated delivery of the same (node, session) identity.

        Lists of rules/responses/events are unioned and later de-duplicated by
        rule identity; scalar state uses the most advanced value for counters
        and a logical OR for blacklist flags.  This keeps a duplicated Session
        Establishment from producing two canonical sessions or rule sets.
        """
        if len(records) == 1:
            return copy.deepcopy(records[0])

        merged: Dict[str, Any] = copy.deepcopy(records[0])
        list_fields = {
            "pdr",
            "far",
            "qer",
            "responses",
            "response",
            "events",
            "reconnect_events",
            "connection_events",
            "observed_rules",
        }
        dict_fields = {"association", "observed", "installed_rules"}
        max_fields = {"recovery_attempts", "retry_count", "retries"}
        or_fields = {"blacklisted", "blacklist"}

        for record in records[1:]:
            for field_name, value in record.items():
                if field_name in list_fields and isinstance(value, list):
                    existing = merged.get(field_name)
                    if isinstance(existing, list):
                        existing.extend(value)
                    else:
                        merged[field_name] = list(value)
                elif field_name in dict_fields and isinstance(value, dict):
                    existing = merged.get(field_name)
                    if isinstance(existing, dict):
                        cls._deep_merge(existing, value)
                    else:
                        merged[field_name] = dict(value)
                elif field_name in max_fields:
                    current = int_value(merged.get(field_name), 0) or 0
                    incoming = int_value(value, 0) or 0
                    merged[field_name] = max(current, incoming)
                elif field_name in or_fields:
                    merged[field_name] = truthy_value(merged.get(field_name)) or truthy_value(value)
                elif value not in (None, "", [], {}):
                    current = merged.get(field_name)
                    if current in (None, "", [], {}):
                        merged[field_name] = value
                    elif field_name == "blacklist_reason" and str(value) not in str(current):
                        merged[field_name] = "{}; {}".format(current, value)
        return merged

    @staticmethod
    def _dedupe_desired_lists(session: Dict[str, Any]) -> None:
        for kind, field_name in (
            (RuleKind.PDR, "pdr"),
            (RuleKind.FAR, "far"),
            (RuleKind.QER, "qer"),
        ):
            items = as_list(session.get(field_name))
            if not items:
                continue
            by_id: Dict[str, Dict[str, Any]] = {}
            order: List[str] = []
            for spec in items:
                if not isinstance(spec, dict):
                    continue
                rule_id = text_value(
                    spec.get("rule_id")
                    or spec.get("ruleId")
                    or spec.get("{}_{}".format(kind.lower(), "id"))
                    or spec.get("id"),
                )
                if not rule_id:
                    continue
                if rule_id not in by_id:
                    by_id[rule_id] = dict(spec)
                    order.append(rule_id)
                else:
                    for key, value in spec.items():
                        if value not in (None, "", [], {}):
                            by_id[rule_id].setdefault(key, value)
                    try:
                        old_version = int(by_id[rule_id].get("version", 1) or 1)
                        new_version = int(spec.get("version", old_version) or old_version)
                        by_id[rule_id]["version"] = max(old_version, new_version)
                    except (TypeError, ValueError):
                        pass
            session[field_name] = [by_id[rule_id] for rule_id in order]

    def _collect_events(self) -> List[Dict[str, Any]]:
        events: List[Dict[str, Any]] = []
        top_events = (
            self.payload.get("events")
            or self.payload.get("reconnect_events")
            or self.payload.get("connection_events")
        )
        for raw_event in as_list(top_events):
            if isinstance(raw_event, dict):
                event = dict(raw_event)
                event["_sequence"] = len(events)
                event["_source"] = "payload"
                event.setdefault("node_id", self.payload.get("node_id"))
                events.append(event)

        for session in self.session_raws:
            for field_name in ("events", "reconnect_events", "connection_events"):
                for raw_event in as_list(session.get(field_name)):
                    if not isinstance(raw_event, dict):
                        continue
                    event = dict(raw_event)
                    event["_sequence"] = len(events)
                    event["_source"] = f"session:{session['session_id']}"
                    event.setdefault("session_id", session["session_id"])
                    event.setdefault("node_id", session["node_id"])
                    events.append(event)
        return events

    def resolve_association_id(self, obj: Dict[str, Any]) -> str:
        inline = obj.get("association")
        association_id = text_value(
            obj.get("association_id")
            or obj.get("associationId")
            or (inline.get("association_id") if isinstance(inline, dict) else None)
            or (inline.get("id") if isinstance(inline, dict) else None),
        )
        if association_id and association_id in self.associations:
            return association_id

        node_id = text_value(obj.get("node_id") or obj.get("nodeId"))
        if not node_id and isinstance(inline, dict):
            node_id = text_value(
                inline.get("node_id") or inline.get("upf_node_id") or inline.get("peer_node_id")
            )
        for candidate_id, association in self.associations.items():
            if node_id and association["node_id"] == node_id:
                return candidate_id
        if association_id:
            return association_id
        return f"node:{node_id or 'UNSPECIFIED_NODE'}"

    def context_for_association(self, association_id: str) -> Dict[str, Any]:
        context = self.contexts.get(association_id)
        if context is not None:
            return context
        association = self.associations.get(
            association_id,
            {
                "association_id": association_id,
                "node_id": association_id[5:] if association_id.startswith("node:") else association_id,
                "state": "UNKNOWN",
                "restart_counter": None,
                "previous_restart_counter": None,
                "state_preserved": None,
                "raw": {},
            },
        )
        context = {
            "association": association,
            "classification": RestartClassification.NONE,
            "event": None,
            "state": association["state"],
            "replayable": False,
            "rebuild_required": False,
        }
        self.contexts[association_id] = context
        return context

    def _build_contexts(self) -> Dict[str, Dict[str, Any]]:
        contexts: Dict[str, Dict[str, Any]] = {}
        for association_id, association in self.associations.items():
            contexts[association_id] = {
                "association": association,
                "classification": RestartClassification.NONE,
                "event": None,
                "state": association["state"],
                "replayable": False,
                "rebuild_required": False,
            }

        for event in self.events:
            association_id = self.resolve_association_id(event)
            context = contexts.get(association_id)
            if context is None:
                node_id = text_value(event.get("node_id"), "UNSPECIFIED_NODE")
                association = {
                    "association_id": association_id,
                    "node_id": node_id,
                    "state": "UNKNOWN",
                    "restart_counter": int_value(event.get("restart_counter")),
                    "previous_restart_counter": int_value(
                        event.get("previous_restart_counter")
                    ),
                    "state_preserved": event.get("state_preserved"),
                    "raw": event,
                }
                context = {
                    "association": association,
                    "classification": RestartClassification.NONE,
                    "event": None,
                    "state": "UNKNOWN",
                    "replayable": False,
                    "rebuild_required": False,
                }
                contexts[association_id] = context

            classification = classify_restart(context["association"], event)
            event_type = normalize_event_type(event.get("type") or event.get("event"))
            if "DOWN" in event_type:
                context["state"] = "DOWN"
            elif any(token in event_type for token in ("UP", "CONNECTED", "RECONNECTED", "ESTABLISHED")):
                context["state"] = "UP"
            elif event.get("state"):
                context["state"] = upper_value(event.get("state"), context["state"])

            if classification == RestartClassification.REBUILD_REQUIRED:
                context["classification"] = RestartClassification.REBUILD_REQUIRED
                context["event"] = event
                context["rebuild_required"] = True
                context["replayable"] = False
            elif classification == RestartClassification.REPLAYABLE and (
                context["classification"] != RestartClassification.REBUILD_REQUIRED
            ):
                context["classification"] = RestartClassification.REPLAYABLE
                context["event"] = event
                context["replayable"] = True

        for context in contexts.values():
            if context["classification"] == RestartClassification.NONE:
                classification = classify_association_state(context["association"])
                if classification != RestartClassification.NONE:
                    context["classification"] = classification
                    context["replayable"] = classification == RestartClassification.REPLAYABLE
                    context["rebuild_required"] = (
                        classification == RestartClassification.REBUILD_REQUIRED
                    )
                    context["event"] = context["association"].get("raw")
        return contexts

    def _responses_for(self, session: Dict[str, Any]) -> List[Dict[str, Any]]:
        responses: List[Dict[str, Any]] = []
        for key in ("responses", "response"):
            for response in as_list(session.get(key)):
                if isinstance(response, dict):
                    responses.append(response)
        return responses

    def _latest_establishment(self, session: Dict[str, Any]) -> Tuple[Optional[bool], str]:
        responses = self._responses_for(session)
        establishment = [
            response
            for response in responses
            if "ESTABLISH" in normalize_event_type(
                response.get("message_type") or response.get("type")
            )
        ]
        if not establishment:
            establishment = responses
        if not establishment:
            return None, ""
        latest = establishment[-1]
        cause = latest.get("overall_cause") or latest.get("cause") or latest.get("result")
        accepted = latest.get("accepted", latest.get("success"))
        if accepted is None:
            accepted = accepted_cause(cause)
        if accepted is None:
            accepted = True
        return bool(accepted), text_value(cause)

    def _iter_result_items(self, response: Dict[str, Any]):
        for field_name in ("rule_results", "rules", "rule_responses", "results"):
            for item in as_list(response.get(field_name)):
                if isinstance(item, dict):
                    yield item, None
                elif isinstance(item, str):
                    yield {"rule_id": item}, None

        rule_lists = (
            ("PDR", "created_pdr"),
            ("PDR", "updated_pdr"),
            ("PDR", "failed_pdr"),
            ("FAR", "created_far"),
            ("FAR", "updated_far"),
            ("FAR", "failed_far"),
            ("QER", "created_qer"),
            ("QER", "updated_qer"),
            ("QER", "failed_qer"),
        )
        for kind, field_name in rule_lists:
            for item in as_list(response.get(field_name)):
                if isinstance(item, dict):
                    normalized = dict(item)
                    normalized.setdefault("_kind_hint", kind)
                    yield normalized, kind
                elif isinstance(item, str):
                    yield {"rule_id": item, "_kind_hint": kind}, kind

    def _collect_rule_results(
        self, session: Dict[str, Any]
    ) -> Tuple[Dict[Tuple[str, str], Dict[str, Any]], int]:
        results: Dict[Tuple[str, str], Dict[str, Any]] = {}
        repeated_result_count = 0
        for response_index, response in enumerate(self._responses_for(session)):
            for item, _hint in self._iter_result_items(response):
                kind = upper_value(
                    item.get("kind")
                    or item.get("rule_type")
                    or item.get("_kind_hint")
                    or item.get("type"),
                )
                if kind not in RuleKind.ALL:
                    if "PDR" in kind:
                        kind = RuleKind.PDR
                    elif "FAR" in kind:
                        kind = RuleKind.FAR
                    elif "QER" in kind:
                        kind = RuleKind.QER
                    elif item.get("pdr_id") or item.get("pdrId"):
                        kind = RuleKind.PDR
                    elif item.get("far_id") or item.get("farId"):
                        kind = RuleKind.FAR
                    elif item.get("qer_id") or item.get("qerId"):
                        kind = RuleKind.QER
                    else:
                        continue

                rule_id = text_value(
                    item.get("rule_id")
                    or item.get("ruleId")
                    or item.get(f"{kind.lower()}_id")
                    or item.get("id"),
                )
                if not rule_id:
                    continue

                result_key = (kind, rule_id)
                if result_key in results:
                    repeated_result_count += 1
                cause = item.get("cause", item.get("cause_code", item.get("result")))
                ok = item.get("ok", item.get("accepted", item.get("success")))
                if ok is None:
                    ok = accepted_cause(cause)
                if ok is None:
                    status = upper_value(item.get("status"))
                    if status in {"ACCEPTED", "INSTALLED", "OK", "SUCCESS"}:
                        ok = True
                    elif status in {"FAILED", "REJECTED", "ERROR", "FAILURE"}:
                        ok = False
                    else:
                        failed_list = str(item.get("_kind_hint", "")).startswith("FAILED")
                        if cause is not None:
                            ok = False
                        else:
                            ok = not failed_list

                results[result_key] = {
                    "ok": bool(ok),
                    "cause": text_value(cause)
                    or ("REQUEST_ACCEPTED" if ok else "UNKNOWN_RULE_FAILURE"),
                    "version": int_value(
                        item.get("version", item.get("installed_version", item.get("rule_version")))
                    ),
                    "response_index": response_index,
                }
        return results, repeated_result_count

    def _collect_observed(self, session: Dict[str, Any]) -> Dict[Tuple[str, str], Dict[str, Any]]:
        observed: Dict[Tuple[str, str], Dict[str, Any]] = {}
        roots = []
        if isinstance(session.get("observed"), dict):
            roots.append(session["observed"])
        if isinstance(session.get("installed_rules"), dict):
            roots.append(session["installed_rules"])
        if isinstance(session.get("observed_rules"), list):
            roots.append({"rules": session["observed_rules"]})

        group_fields = {
            RuleKind.PDR: ("pdr", "pdrs", "pdr_rules"),
            RuleKind.FAR: ("far", "fars", "far_rules"),
            RuleKind.QER: ("qer", "qers", "qer_rules"),
        }
        for root in roots:
            for kind, fields in group_fields.items():
                items: List[Any] = []
                for field_name in fields:
                    items.extend(as_list(root.get(field_name)))
                if "rules" in root:
                    items.extend(as_list(root.get("rules")))
                for item in items:
                    if isinstance(item, str):
                        rule_id = item
                        entry: Dict[str, Any] = {"rule_id": rule_id}
                    elif isinstance(item, dict):
                        item_kind = upper_value(item.get("kind") or item.get("rule_type"))
                        if not item_kind:
                            if item.get("pdr_id") or item.get("pdrId"):
                                item_kind = RuleKind.PDR
                            elif item.get("far_id") or item.get("farId"):
                                item_kind = RuleKind.FAR
                            elif item.get("qer_id") or item.get("qerId"):
                                item_kind = RuleKind.QER
                        if item_kind and item_kind not in RuleKind.ALL:
                            continue
                        if item_kind and item_kind != kind:
                            continue
                        rule_id = text_value(
                            item.get("rule_id")
                            or item.get("ruleId")
                            or item.get(f"{kind.lower()}_id")
                            or item.get("id"),
                        )
                        entry = item
                    else:
                        continue
                    if rule_id:
                        observed[(kind, rule_id)] = entry
        return observed

    def _desired_rules(
        self, session: Dict[str, Any]
    ) -> Tuple[Dict[Tuple[str, str], Dict[str, Any]], List[Tuple[str, str, Dict[str, Any]]]]:
        desired: Dict[Tuple[str, str], Dict[str, Any]] = {}
        ordered: List[Tuple[str, str, Dict[str, Any]]] = []
        for kind, field_name in (
            (RuleKind.PDR, "pdr"),
            (RuleKind.FAR, "far"),
            (RuleKind.QER, "qer"),
        ):
            id_aliases = ("rule_id", "ruleId", f"{kind.lower()}_id", "id")
            for spec in as_list(session.get(field_name)):
                if not isinstance(spec, dict):
                    continue
                rule_id = text_value(
                    spec.get("rule_id")
                    or spec.get("ruleId")
                    or spec.get(f"{kind.lower()}_id")
                    or spec.get("id"),
                )
                if not rule_id:
                    continue
                key = (kind, rule_id)
                desired[key] = spec
                ordered.append((kind, rule_id, spec))
        return desired, ordered

    @staticmethod
    def _reference_ids(spec: Dict[str, Any], kind: str) -> List[str]:
        if kind == RuleKind.FAR:
            values = [spec.get("far_id"), spec.get("farId")]
            values.extend(as_list(spec.get("far_ids")))
        else:
            values = [spec.get("qer_id"), spec.get("qerId")]
            values.extend(as_list(spec.get("qer_ids")))
            values.extend(as_list(spec.get("qer_refs")))
        result: List[str] = []
        for value in values:
            rule_id = text_value(value)
            if rule_id and rule_id not in result:
                result.append(rule_id)
        return result

    def _evaluate_session(self, session: Dict[str, Any]) -> Dict[str, Any]:
        node_id = session["node_id"]
        session_id = session["session_id"]
        key = self.session_key(node_id, session_id)
        association_id = self.resolve_association_id(session)
        context = self.context_for_association(association_id)
        restart_classification = context["classification"]

        established, establishment_cause = self._latest_establishment(session)
        results, repeated_rule_result_count = self._collect_rule_results(session)
        observed = self._collect_observed(session)
        desired, ordered_desired = self._desired_rules(session)

        rule_states: List[RuleState] = []
        missing_rules: List[Dict[str, Any]] = []

        for kind, rule_id, spec in ordered_desired:
            desired_version = int_value(
                spec.get("version", spec.get("revision", spec.get("rule_version"))),
                1,
            ) or 1
            result = results.get((kind, rule_id))
            observation = observed.get((kind, rule_id))
            current_version = None
            active = False
            if result and result.get("version") is not None:
                current_version = result["version"]
            if observation:
                observed_version = int_value(
                    observation.get("version", observation.get("rule_version", observation.get("installed_version")))
                )
                if observed_version is not None:
                    current_version = observed_version
                active = truthy_value(observation.get("active", observation.get("installed", True)))

            result_ok = bool(result and result["ok"])
            last_cause = result["cause"] if result else ""
            status = RuleStatus.MISSING
            reason = "No accepted PFCP rule result or active observed installation"

            if restart_classification == RestartClassification.REBUILD_REQUIRED:
                status = RuleStatus.LOST_AFTER_RESTART
                reason = "Association/node restart invalidated this session's user-plane rule state"
            elif result and not result["ok"]:
                if observation and current_version is not None and current_version < desired_version:
                    status = RuleStatus.STALE_VERSION
                    reason = (
                        f"PFCP rule result failed with {last_cause}; active rule remains at "
                        f"version {current_version}, desired version {desired_version}"
                    )
                elif observation and active:
                    status = RuleStatus.FAILED
                    reason = f"Latest PFCP rule result rejected: {last_cause}; old active rule remains"
                else:
                    status = RuleStatus.FAILED
                    reason = f"PFCP rule result rejected: {last_cause}"
            elif observation and current_version is not None and current_version < desired_version:
                status = RuleStatus.STALE_VERSION
                reason = (
                    f"Observed {kind} {rule_id} is version {current_version}; "
                    f"desired version is {desired_version}"
                )
            elif result_ok or (observation and (current_version is None or current_version >= desired_version)):
                status = RuleStatus.INSTALLED
                if result_ok:
                    reason = "Latest PFCP rule result accepted"
                else:
                    reason = "Observed active rule matches desired version"
            elif observation:
                status = RuleStatus.UNKNOWN
                reason = "Observed rule has no usable version and no accepted response result"

            references: Dict[str, List[str]] = {}
            if kind == RuleKind.PDR:
                references[RuleKind.FAR] = self._reference_ids(spec, RuleKind.FAR)
                references[RuleKind.QER] = self._reference_ids(spec, RuleKind.QER)

            rule_state = RuleState(
                kind=kind,
                rule_id=rule_id,
                desired_version=desired_version,
                status=status,
                reason=reason,
                severity="CRITICAL" if kind in (RuleKind.PDR, RuleKind.FAR, RuleKind.QER) else "WARNING",
                current_version=current_version,
                active=active,
                last_cause=last_cause,
                references=references,
            )
            rule_states.append(rule_state)
            if status != RuleStatus.INSTALLED:
                missing_rules.append(
                    {
                        "node_id": node_id,
                        "session_id": session_id,
                        "session_key": key,
                        "association_id": association_id,
                        "kind": kind,
                        "rule_id": rule_id,
                        "status": status,
                        "issue": status,
                        "severity": rule_state.severity,
                        "desired_version": desired_version,
                        "current_version": current_version,
                        "active": active,
                        "last_cause": last_cause,
                        "reason": reason,
                        "recommended_action": self._recommended_action(kind, status, current_version),
                    }
                )

        rule_map = {(state.kind, state.rule_id): state for state in rule_states}
        dependency_issues: List[Dict[str, Any]] = []
        for kind, rule_id, spec in ordered_desired:
            if kind != RuleKind.PDR:
                continue
            for dependency_kind in (RuleKind.FAR, RuleKind.QER):
                for dependency_id in self._reference_ids(spec, dependency_kind):
                    dependency = rule_map.get((dependency_kind, dependency_id))
                    if dependency is None:
                        dependency_issues.append(
                            {
                                "pdr_id": rule_id,
                                "dependency_kind": dependency_kind,
                                "rule_id": dependency_id,
                                "issue": "UNKNOWN_REFERENCE",
                                "reason": f"PDR {rule_id} references missing {dependency_kind} {dependency_id}",
                            }
                        )
                    elif dependency.status != RuleStatus.INSTALLED:
                        dependency_issues.append(
                            {
                                "pdr_id": rule_id,
                                "dependency_kind": dependency_kind,
                                "rule_id": dependency_id,
                                "issue": f"DEPENDENCY_{dependency.status}",
                                "reason": (
                                    f"PDR {rule_id} depends on {dependency_kind} {dependency_id} "
                                    f"with status {dependency.status}"
                                ),
                            }
                        )

        obsolete_rules: List[Dict[str, Any]] = []
        for (kind, rule_id), observation in observed.items():
            if (kind, rule_id) in desired:
                continue
            current_version = int_value(
                observation.get("version", observation.get("rule_version", observation.get("installed_version")))
            )
            obsolete = RuleState(
                kind=kind,
                rule_id=rule_id,
                desired_version=1,
                status=RuleStatus.OBSOLETE_ACTIVE,
                reason="Active rule is absent from the desired rule set and may affect old traffic",
                severity="WARNING",
                current_version=current_version,
                active=truthy_value(observation.get("active", observation.get("installed", True))),
            )
            obsolete_rules.append(obsolete.to_dict())

        recovery_attempts = int_value(
            session.get("recovery_attempts", session.get("retry_count", session.get("retries"))),
            0,
        ) or 0
        blacklist_reasons: List[str] = []
        explicit_blacklist = truthy_value(session.get("blacklisted", session.get("blacklist"))) or bool(
            session.get("blacklist_reason", session.get("blacklistReason"))
        )
        if explicit_blacklist:
            blacklist_reasons.append(
                text_value(
                    session.get("blacklist_reason")
                    or session.get("blacklistReason")
                    or session.get("blacklist_cause"),
                    "OPERATOR_BLACKLIST",
                )
            )

        unresolved = bool(missing_rules) or bool(dependency_issues)
        max_attempts = int_value(self.policy.get("max_recovery_attempts"), 3) or 3
        if (
            self.policy.get("blacklist_on_exhausted_attempts", True)
            and recovery_attempts >= max_attempts
            and unresolved
        ):
            blacklist_reasons.append(
                f"RECOVERY_ATTEMPTS_EXHAUSTED:{recovery_attempts}>={max_attempts}"
            )
        if any(issue["issue"] == "UNKNOWN_REFERENCE" for issue in dependency_issues):
            blacklist_reasons.append("INVALID_RULE_GRAPH:UNKNOWN_REFERENCE")

        blacklisted = bool(blacklist_reasons)
        problem_count = len(missing_rules) + len(dependency_issues)
        if restart_classification == RestartClassification.REBUILD_REQUIRED:
            status = SessionStatus.REBUILD_REQUIRED
        elif blacklisted:
            status = SessionStatus.BLACKLISTED
        elif problem_count:
            if established is False and not any(state.status == RuleStatus.INSTALLED for state in rule_states):
                status = SessionStatus.FAILED
            else:
                status = SessionStatus.PARTIAL
        else:
            status = SessionStatus.HEALTHY

        warnings: List[str] = []
        if established is None:
            warnings.append(f"Session {key} has no parseable establishment response")
        if restart_classification == RestartClassification.REBUILD_REQUIRED and context.get("event"):
            warnings.append(
                f"Restart event for {association_id} requires full session rebuild: "
                f"{normalize_event_type(context['event'].get('type') or context['event'].get('event'))}"
            )

        return {
            "session_key": key,
            "node_id": node_id,
            "session_id": session_id,
            "association_id": association_id,
            "association_state": context["state"],
            "priority": int_value(session.get("priority"), 100) or 100,
            "status": status,
            "establishment_accepted": established,
            "establishment_cause": establishment_cause,
            "complete": status == SessionStatus.HEALTHY,
            "recovery_attempts": recovery_attempts,
            "repeated_rule_result_count": repeated_rule_result_count,
            "blacklisted": blacklisted,
            "blacklist_reasons": blacklist_reasons,
            "restart_classification": restart_classification,
            "rules": [state.to_dict() for state in rule_states],
            "missing_rules": missing_rules,
            "obsolete_rules": obsolete_rules,
            "dependency_issues": dependency_issues,
            "warnings": warnings,
        }

    @staticmethod
    def _recommended_action(kind: str, status: str, current_version: Optional[int]) -> str:
        if status == RuleStatus.LOST_AFTER_RESTART:
            return ActionType.REBUILD_SESSION
        if status == RuleStatus.STALE_VERSION or (
            status in {RuleStatus.FAILED, RuleStatus.UNKNOWN} and current_version is not None
        ):
            if kind == RuleKind.QER:
                return ActionType.UPDATE_QER
            if kind == RuleKind.FAR:
                return ActionType.UPDATE_FAR
            return ActionType.UPDATE_PDR
        if kind == RuleKind.QER:
            return ActionType.INSTALL_QER
        if kind == RuleKind.FAR:
            return ActionType.INSTALL_FAR
        return ActionType.INSTALL_PDR

    def _blacklist_report(self, evaluation: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "session_key": evaluation["session_key"],
            "node_id": evaluation["node_id"],
            "session_id": evaluation["session_id"],
            "association_id": evaluation["association_id"],
            "reasons": evaluation["blacklist_reasons"],
            "recovery_attempts": evaluation["recovery_attempts"],
            "missing_rule_ids": [item["rule_id"] for item in evaluation["missing_rules"]],
            "dependency_issues": evaluation["dependency_issues"],
            "recommended_action": ActionType.QUARANTINE_SESSION,
            "manual_review_required": True,
        }

    @staticmethod
    def _session_report(evaluation: Dict[str, Any]) -> Dict[str, Any]:
        report = {
            key: value
            for key, value in evaluation.items()
            if key not in {
                "rules",
                "missing_rules",
                "obsolete_rules",
                "dependency_issues",
                "warnings",
            }
        }
        report["rules"] = evaluation["rules"]
        report["missing_rules"] = evaluation["missing_rules"]
        report["obsolete_rules"] = evaluation["obsolete_rules"]
        report["dependency_issues"] = evaluation["dependency_issues"]
        report["warnings"] = evaluation["warnings"]
        return report

    def _association_report(self, context: Dict[str, Any]) -> Dict[str, Any]:
        association = context["association"]
        event = context.get("event") or {}
        return {
            "association_id": association["association_id"],
            "node_id": association["node_id"],
            "state": context["state"],
            "restart_counter": association.get("restart_counter"),
            "previous_restart_counter": association.get("previous_restart_counter"),
            "state_preserved": association.get("state_preserved"),
            "restart_classification": context["classification"],
            "replayable": context["classification"] == RestartClassification.REPLAYABLE,
            "rebuild_required": context["classification"] == RestartClassification.REBUILD_REQUIRED,
            "latest_event_type": normalize_event_type(event.get("type") or event.get("event")) if event else "",
        }

    def _build_report(self) -> Dict[str, Any]:
        statuses = [evaluation["status"] for evaluation in self.evaluations]
        if any(status in {SessionStatus.BLACKLISTED, SessionStatus.FAILED} for status in statuses):
            overall_status = "CRITICAL"
        elif any(
            status in {SessionStatus.PARTIAL, SessionStatus.REBUILD_REQUIRED}
            for status in statuses
        ):
            overall_status = "DEGRADED"
        else:
            overall_status = "HEALTHY"

        summary = {
            "node_count": len({evaluation["node_id"] for evaluation in self.evaluations}),
            "association_count": len(self.contexts),
            "session_count": len(self.evaluations),
            "healthy_session_count": sum(
                evaluation["status"] == SessionStatus.HEALTHY for evaluation in self.evaluations
            ),
            "partial_session_count": sum(
                evaluation["status"] == SessionStatus.PARTIAL for evaluation in self.evaluations
            ),
            "failed_session_count": sum(
                evaluation["status"] == SessionStatus.FAILED for evaluation in self.evaluations
            ),
            "rebuild_required_session_count": sum(
                evaluation["status"] == SessionStatus.REBUILD_REQUIRED
                for evaluation in self.evaluations
            ),
            "blacklisted_session_count": len(self.blacklist_sessions),
            "missing_rule_count": len(self.missing_rules),
            "replayable_association_count": sum(
                context["classification"] == RestartClassification.REPLAYABLE
                for context in self.contexts.values()
            ),
            "rebuild_association_count": sum(
                context["classification"] == RestartClassification.REBUILD_REQUIRED
                for context in self.contexts.values()
            ),
            "traffic_allowed_session_count": sum(
                gate["traffic_allowed"] for gate in self.traffic_gates
            ),
            "control_plane_accepted_session_count": sum(
                evaluation["establishment_accepted"] is True for evaluation in self.evaluations
            ),
            "user_plane_ready_session_count": sum(
                gate["user_plane_ready"] for gate in self.traffic_gates
            ),
            "traffic_blocked_session_count": sum(
                not gate["traffic_allowed"] for gate in self.traffic_gates
            ),
            "quarantined_session_count": sum(
                gate["decision"] == "QUARANTINE" for gate in self.traffic_gates
            ),
            "duplicate_session_group_count": len(self.duplicate_sessions),
            "duplicate_record_count": sum(
                item["duplicate_record_count"] - 1 for item in self.duplicate_sessions
            ),
            "worst_case_first_packet_ms": self.recovery_sla["worst_case_estimated_first_packet_ms"],
            "recovery_sla_all_within_limit": self.recovery_sla["all_estimated_within_sla"],
            "overall_status": overall_status,
        }

        return {
            "schema_version": "pfcp-state-report/1.0",
            "tool": "pfcp-session-state-validator",
            "network_access": False,
            "control_plane_vs_user_plane": {
                "principle": (
                    "A REQUEST_ACCEPTED establishment only proves the control message "
                    "was accepted; business traffic is allowed only when the user-plane "
                    "rule set is fully installed at the desired versions and verified."
                ),
                "incomplete_session_business_traffic": "ZERO",
                "first_packet_sla_limit_ms": self.recovery_sla["limit_ms"],
            },
            "summary": summary,
            "associations": [self._association_report(context) for context in self.contexts.values()],
            "sessions": [self._session_report(evaluation) for evaluation in self.evaluations],
            "missing_rules": self.missing_rules,
            "blacklist_sessions": self.blacklist_sessions,
            "recovery_order": self.recovery_order,
            "traffic_policy": TRAFFIC_POLICY,
            "traffic_gates": self.traffic_gates,
            "traffic_control": self.traffic_control,
            "recovery_sla": self.recovery_sla,
            "duplicate_sessions": self.duplicate_sessions,
            "warnings": self.warnings,
        }
