"""Dependency-aware recovery planning for offline PFCP state reports."""

from typing import Any, Dict, List, Optional

from .models import (
    ActionType,
    RecoveryAction,
    RestartClassification,
    RuleKind,
    RuleStatus,
    step_duration_ms,
)


HEALTHY_ASSOCIATION_STATES = {"UP", "ESTABLISHED", "CONNECTED", "ACTIVE", "READY"}
RULE_LAYER_ORDER = (RuleKind.QER, RuleKind.FAR, RuleKind.PDR)


def _association_needs_action(context: Dict[str, Any]) -> bool:
    state = str(context.get("state", "UNKNOWN")).upper()
    if state not in HEALTHY_ASSOCIATION_STATES:
        return True
    if context.get("classification") != RestartClassification.NONE:
        return True
    event = context.get("event") or {}
    event_type = str(event.get("type") or event.get("event") or "").upper().replace("-", "_")
    return any(token in event_type for token in ("DOWN", "RECONNECT", "RESTART", "CONNECTED"))


def _association_action(context: Dict[str, Any]) -> RecoveryAction:
    association = context["association"]
    association_id = association["association_id"]
    node_id = association["node_id"]
    classification = context.get("classification", RestartClassification.NONE)
    if classification == RestartClassification.REBUILD_REQUIRED:
        mode = "REBUILD"
        reason = (
            "PFCP/node restart changed restart state or indicated state loss; "
            "re-establish association and rebuild session contexts"
        )
    elif classification == RestartClassification.REPLAYABLE:
        mode = "REPLAY"
        reason = "Association reconnected while session state is preserved; verify association and replay idempotent rules"
    else:
        mode = "CONNECT"
        reason = f"PFCP association state is {context.get('state')}; establish association before rule recovery"

    return RecoveryAction(
        action_id=f"ensure-association::{association_id}",
        action=ActionType.ENSURE_ASSOCIATION,
        node_id=node_id,
        mode=mode,
        reason=reason,
        parameters={
            "association_id": association_id,
            "current_state": context.get("state"),
            "restart_classification": classification,
            "restart_counter": association.get("restart_counter"),
            "previous_restart_counter": association.get("previous_restart_counter"),
            "state_preserved": association.get("state_preserved"),
            "idempotency_key": "ensure-association::{}".format(association_id),
            "estimated_duration_ms": step_duration_ms(ActionType.ENSURE_ASSOCIATION),
            "dry_run": True,
        },
        priority=0,
    )


def _repair_action_type(kind: str, missing_rule: Dict[str, Any]) -> str:
    status = missing_rule.get("status")
    current_version = missing_rule.get("current_version")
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


def _rule_action_id(session_key: str, kind: str, rule_id: str) -> str:
    return f"repair::{session_key}::{kind}::{rule_id}"


def _reference_ids(spec: Dict[str, Any], kind: str) -> List[str]:
    if kind == RuleKind.FAR:
        values = [spec.get("far_id"), spec.get("farId")]
        values.extend(spec.get("far_ids") or [])
    else:
        values = [spec.get("qer_id"), spec.get("qerId")]
        values.extend(spec.get("qer_ids") or [])
        values.extend(spec.get("qer_refs") or [])
    result: List[str] = []
    for value in values:
        if value is None:
            continue
        rule_id = str(value).strip()
        if rule_id and rule_id not in result:
            result.append(rule_id)
    return result


def _plan_blacklisted(evaluation: Dict[str, Any], association_action_id: Optional[str]) -> List[RecoveryAction]:
    action = RecoveryAction(
        action_id=f"quarantine::{evaluation['session_key']}",
        action=ActionType.QUARANTINE_SESSION,
        node_id=evaluation["node_id"],
        session_id=evaluation["session_id"],
        mode="MANUAL",
        reason="Session is blacklisted and must not receive automated rule replay: "
        + "; ".join(evaluation["blacklist_reasons"]),
        depends_on=[association_action_id] if association_action_id else [],
        parameters={
            "blacklist_reasons": evaluation["blacklist_reasons"],
            "recovery_attempts": evaluation["recovery_attempts"],
            "missing_rule_ids": [item["rule_id"] for item in evaluation["missing_rules"]],
            "manual_review_required": True,
            "traffic_action": "QUARANTINE_OR_DRAIN",
            "idempotency_key": "quarantine::{}".format(evaluation["session_key"]),
        },
        priority=1,
    )
    return [action]


def _plan_rebuild(
    engine: Any,
    evaluation: Dict[str, Any],
    association_action_id: Optional[str],
) -> List[RecoveryAction]:
    session_key = evaluation["session_key"]
    raw_session = engine.session_by_key.get(session_key, {})
    rule_ids = {
        kind: [spec.get("rule_id") or spec.get(f"{kind.lower()}_id") for spec in raw_session.get(field, [])]
        for kind, field in ((RuleKind.PDR, "pdr"), (RuleKind.FAR, "far"), (RuleKind.QER, "qer"))
    }
    rule_ids = {
        kind: [str(rule_id) for rule_id in ids if rule_id is not None]
        for kind, ids in rule_ids.items()
    }
    context = engine.contexts.get(evaluation["association_id"], {})
    event = context.get("event") or {}
    rebuild_id = f"rebuild::{session_key}"
    rebuild_action = RecoveryAction(
        action_id=rebuild_id,
        action=ActionType.REBUILD_SESSION,
        node_id=evaluation["node_id"],
        session_id=evaluation["session_id"],
        mode="FULL_SESSION_ESTABLISHMENT",
        reason=(
            "Restart classification is REBUILD_REQUIRED; incremental replay cannot restore "
            "lost PFCP session state"
        ),
        depends_on=[association_action_id] if association_action_id else [],
        parameters={
            "association_id": evaluation["association_id"],
            "restart_event_type": str(event.get("type") or event.get("event") or ""),
            "restart_counter": event.get("restart_counter") or context.get("association", {}).get("restart_counter"),
            "rule_ids": rule_ids,
            "message_sequence": [
                "PFCP_ASSOCIATION_SETUP",
                "PFCP_SESSION_ESTABLISHMENT",
                "RULE_VERIFICATION",
            ],
            "idempotency_key": "rebuild::{}".format(session_key),
            "estimated_duration_ms": step_duration_ms(ActionType.REBUILD_SESSION),
            "dry_run": True,
        },
        priority=2,
    )
    verify_action = RecoveryAction(
        action_id=f"verify::{session_key}",
        action=ActionType.VERIFY_RULES,
        node_id=evaluation["node_id"],
        session_id=evaluation["session_id"],
        mode="VERIFY",
        reason="Verify all rebuilt PDR/FAR/QER versions and references after session establishment",
        depends_on=[rebuild_id],
        parameters={
            "expected_rules": [
                {"kind": rule["kind"], "rule_id": rule["rule_id"], "version": rule["desired_version"]}
                for rule in evaluation["rules"]
            ],
            "check_references": True,
            "check_stale_qer": True,
            "idempotency_key": "verify::{}".format(session_key),
            "estimated_duration_ms": step_duration_ms(ActionType.VERIFY_RULES),
        },
        priority=9,
    )
    return [rebuild_action, verify_action]


def _plan_replay(
    engine: Any,
    evaluation: Dict[str, Any],
    association_action_id: Optional[str],
) -> List[RecoveryAction]:
    session_key = evaluation["session_key"]
    raw_session = engine.session_by_key.get(session_key, {})
    actions: List[RecoveryAction] = []
    repair_ids: Dict[tuple, str] = {}

    for kind in RULE_LAYER_ORDER:
        missing_for_kind = [
            item for item in evaluation["missing_rules"] if item["kind"] == kind
        ]
        missing_for_kind.sort(key=lambda item: item["rule_id"])
        for missing_rule in missing_for_kind:
            rule_id = missing_rule["rule_id"]
            action_id = _rule_action_id(session_key, kind, rule_id)
            depends_on: List[str] = [association_action_id] if association_action_id else []

            if kind == RuleKind.PDR:
                spec = next(
                    (
                        candidate
                        for candidate in raw_session.get("pdr", [])
                        if str(candidate.get("rule_id") or candidate.get("pdr_id")) == rule_id
                    ),
                    {},
                )
                for dependency_kind in (RuleKind.QER, RuleKind.FAR):
                    for dependency_id in _reference_ids(spec, dependency_kind):
                        dependency_action = repair_ids.get((dependency_kind, dependency_id))
                        if dependency_action:
                            depends_on.append(dependency_action)

            repair_action_type = _repair_action_type(kind, missing_rule)
            desired_version = missing_rule["desired_version"]
            action = RecoveryAction(
                action_id=action_id,
                action=repair_action_type,
                node_id=evaluation["node_id"],
                session_id=evaluation["session_id"],
                kind=kind,
                rule_id=rule_id,
                mode="IDEMPOTENT_REPLAY",
                reason=missing_rule["reason"],
                depends_on=depends_on,
                parameters={
                    "status": missing_rule["status"],
                    "desired_version": desired_version,
                    "current_version": missing_rule.get("current_version"),
                    "last_cause": missing_rule.get("last_cause", ""),
                    "reference_order": ["QER", "FAR", "PDR"],
                    "idempotency_key": "{}::{}::{}::v{}".format(
                        session_key, kind, rule_id, desired_version
                    ),
                    "estimated_duration_ms": step_duration_ms(repair_action_type),
                    "dry_run": True,
                },
                priority=3 + RULE_LAYER_ORDER.index(kind),
            )
            actions.append(action)
            repair_ids[(kind, rule_id)] = action_id

    delete_actions: List[RecoveryAction] = []
    for obsolete in sorted(evaluation.get("obsolete_rules", []), key=lambda item: (item["kind"], item["rule_id"])):
        action_id = f"delete-obsolete::{session_key}::{obsolete['kind']}::{obsolete['rule_id']}"
        delete_action = RecoveryAction(
            action_id=action_id,
            action=ActionType.DELETE_OBSOLETE_RULE,
            node_id=evaluation["node_id"],
            session_id=evaluation["session_id"],
            kind=obsolete["kind"],
            rule_id=obsolete["rule_id"],
            mode="CLEANUP",
            reason="Remove active rule that is no longer in the desired configuration",
            depends_on=[action.action_id for action in actions],
            parameters={
                "current_version": obsolete.get("current_version"),
                "active": obsolete.get("active"),
                    "idempotency_key": "delete-obsolete::{}::{}::{}".format(
                        session_key, obsolete["kind"], obsolete["rule_id"]
                    ),
                    "estimated_duration_ms": step_duration_ms(ActionType.DELETE_OBSOLETE_RULE),
                "dry_run": True,
            },
            priority=8,
        )
        delete_actions.append(delete_action)

    if not actions and not delete_actions:
        return []

    verify_dependencies = [action.action_id for action in actions + delete_actions]
    verify_action = RecoveryAction(
        action_id=f"verify::{session_key}",
        action=ActionType.VERIFY_RULES,
        node_id=evaluation["node_id"],
        session_id=evaluation["session_id"],
        mode="VERIFY",
        reason="Confirm installed versions, PDR-to-FAR/QER references and absence of stale QER",
        depends_on=verify_dependencies,
        parameters={
            "expected_rules": [
                {"kind": rule["kind"], "rule_id": rule["rule_id"], "version": rule["desired_version"]}
                for rule in evaluation["rules"]
            ],
            "check_references": True,
            "check_stale_qer": True,
            "expected_obsolete_removals": [
                {"kind": item["kind"], "rule_id": item["rule_id"]}
                for item in evaluation.get("obsolete_rules", [])
            ],
            "idempotency_key": "verify::{}".format(session_key),
            "estimated_duration_ms": step_duration_ms(ActionType.VERIFY_RULES),
        },
        priority=9,
    )
    return actions + delete_actions + [verify_action]


def build_recovery_order(engine: Any) -> List[Dict[str, Any]]:
    """Build an ordered action plan grouped by PFCP node and association."""
    groups: Dict[tuple, List[Dict[str, Any]]] = {}
    for evaluation in engine.evaluations:
        association_id = evaluation.get("association_id") or f"node:{evaluation['node_id']}"
        groups.setdefault((evaluation["node_id"], association_id), []).append(evaluation)

    ordered_actions: List[RecoveryAction] = []
    for (node_id, association_id) in sorted(groups, key=lambda group: (group[0], group[1])):
        context = engine.contexts.get(association_id)
        if context is None:
            context = engine.context_for_association(association_id)

        association_action_id: Optional[str] = None
        if _association_needs_action(context):
            association_action = _association_action(context)
            ordered_actions.append(association_action)
            association_action_id = association_action.action_id

        sessions = sorted(
            groups[(node_id, association_id)],
            key=lambda evaluation: (
                not evaluation["blacklisted"],
                -int(evaluation.get("priority") or 100),
                evaluation["session_id"],
            ),
        )
        for evaluation in sessions:
            if evaluation["blacklisted"]:
                ordered_actions.extend(_plan_blacklisted(evaluation, association_action_id))
            elif evaluation["restart_classification"] == RestartClassification.REBUILD_REQUIRED:
                ordered_actions.extend(_plan_rebuild(engine, evaluation, association_action_id))
            else:
                ordered_actions.extend(_plan_replay(engine, evaluation, association_action_id))

    deduped_actions: List[RecoveryAction] = []
    seen_action_ids = set()
    for action in ordered_actions:
        if action.action_id in seen_action_ids:
            continue
        seen_action_ids.add(action.action_id)
        deduped_actions.append(action)

    for order, action in enumerate(deduped_actions, start=1):
        action.order = order
    return [action.to_dict() for action in deduped_actions]
