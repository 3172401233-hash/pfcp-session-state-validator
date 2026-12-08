import unittest

from pfcp_state import analyze_scenario
from pfcp_state.traffic import DataPlane, PacketPipeline, evaluate_gate
from tests.test_partial_response import build_partial_scenario
from tests.test_node_restart import build_restart_scenario


def build_healthy_scenario():
    return {
        "node_id": "upf-gate-ok",
        "association": {"association_id": "assoc-gate-ok", "node_id": "upf-gate-ok", "state": "UP"},
        "session_id": "sess-gate-ok",
        "pdr": [
            {
                "rule_id": "pdr-1",
                "version": 1,
                "precedence": 100,
                "source_interface": "ACCESS",
                "teid": "0xABC",
                "ue_ip_address": "10.1.1.1",
                "far_id": "far-1",
                "qer_id": "qer-1",
            }
        ],
        "far": [
            {
                "rule_id": "far-1",
                "apply_action": "FORWARD",
                "destination_interface": "CORE",
                "tunnel_id": "tun-gate-ok",
            }
        ],
        "qer": [{"rule_id": "qer-1", "version": 1, "gate_status": "OPEN"}],
        "responses": [
            {
                "message_type": "SESSION_ESTABLISHMENT_RESPONSE",
                "overall_cause": "REQUEST_ACCEPTED",
                "rule_results": [
                    {"kind": "PDR", "rule_id": "pdr-1", "cause": "REQUEST_ACCEPTED"},
                    {"kind": "FAR", "rule_id": "far-1", "cause": "REQUEST_ACCEPTED"},
                    {"kind": "QER", "rule_id": "qer-1", "cause": "REQUEST_ACCEPTED"},
                ],
            }
        ],
    }


class TrafficGateDecisionTests(unittest.TestCase):
    def test_partial_session_gate_is_closed_drop_all(self):
        report = analyze_scenario(build_partial_scenario())
        gate = report["traffic_gates"][0]

        self.assertFalse(gate["traffic_allowed"])
        self.assertEqual("DROP_ALL", gate["decision"])
        self.assertEqual("CLOSED", gate["gate_mode"])
        self.assertEqual("ZERO", gate["business_traffic"])
        self.assertEqual("CLOSE_GATE_DROP_ALL", gate["gate_action"])
        self.assertIn("RULE_STALE_VERSION", gate["reason_codes"])
        self.assertTrue(gate["reopens_after_verify"])

        self.assertEqual(0, report["summary"]["traffic_allowed_session_count"])
        self.assertEqual(1, report["summary"]["traffic_blocked_session_count"])
        self.assertEqual("ZERO", report["traffic_policy"]["incomplete_session_business_traffic"])

        control_actions = report["traffic_control"]
        close_action = next(
            action for action in control_actions if action["session_key"] == gate["session_key"]
        )
        self.assertEqual("CLOSE_BEFORE_RECOVERY", close_action["phase"])
        self.assertEqual("ZERO", close_action["parameters"]["business_traffic"])
        self.assertEqual("DROP_ALL", close_action["traffic_action"])

    def test_healthy_session_gate_is_open(self):
        report = analyze_scenario(build_healthy_scenario())
        gate = report["traffic_gates"][0]

        self.assertTrue(gate["traffic_allowed"])
        self.assertEqual("ALLOW", gate["decision"])
        self.assertEqual("OPEN", gate["gate_mode"])
        self.assertEqual("ALLOWED", gate["business_traffic"])
        self.assertEqual("KEEP_OPEN", report["traffic_control"][0]["phase"])
        self.assertEqual(1, report["summary"]["traffic_allowed_session_count"])

    def test_blacklisted_session_is_quarantined(self):
        scenario = build_partial_scenario()
        scenario["recovery_attempts"] = 3
        scenario["policy"] = {"max_recovery_attempts": 3}
        report = analyze_scenario(scenario)
        gate = report["traffic_gates"][0]

        self.assertFalse(gate["traffic_allowed"])
        self.assertEqual("QUARANTINE", gate["decision"])
        self.assertEqual("QUARANTINE_OR_DRAIN", gate["gate_action"])
        self.assertFalse(gate["reopens_after_verify"])
        self.assertEqual(1, report["summary"]["quarantined_session_count"])

    def test_restart_rebuild_session_gate_closed(self):
        report = analyze_scenario(build_restart_scenario())
        gate = report["traffic_gates"][0]

        self.assertFalse(gate["traffic_allowed"])
        self.assertEqual("DROP_ALL", gate["decision"])
        self.assertIn("REBUILD_REQUIRED", gate["reason_codes"])

    def test_gate_function_is_defensive_with_minimal_evaluation(self):
        gate = evaluate_gate(
            {
                "session_key": "node/x",
                "node_id": "node",
                "session_id": "x",
                "association_id": "a",
                "establishment_accepted": None,
                "blacklisted": False,
                "restart_classification": "NONE",
                "status": "HEALTHY",
                "association_state": "UP",
                "missing_rules": [],
                "dependency_issues": [],
                "obsolete_rules": [],
                "blacklist_reasons": [],
            }
        )
        self.assertTrue(gate["traffic_allowed"])


class ForwardingPipelineGateTests(unittest.TestCase):
    def _plane_with_partial_rules(self):
        plane = DataPlane()
        key = "upf-test-1/sess-partial"
        plane.install(
            key, "PDR", "pdr-ok",
            spec={"rule_id": "pdr-ok", "source_interface": "ACCESS", "teid": "0x1",
                  "ue_ip_address": "10.0.0.1", "far_id": "far-ok", "qer_id": "qer-old",
                  "precedence": 100},
            version=1,
        )
        plane.install(
            key, "FAR", "far-ok",
            spec={"rule_id": "far-ok", "apply_action": "FORWARD", "destination_interface": "CORE",
                  "tunnel_id": "tun-correct"},
            version=1,
        )
        plane.install(
            key, "QER", "qer-old",
            spec={"rule_id": "qer-old", "gate_status": "OPEN"},
            version=1,
        )
        return plane, key

    def test_closed_gate_drops_even_when_rules_exist(self):
        plane, key = self._plane_with_partial_rules()
        pipeline = PacketPipeline(plane)
        packet = {"id": "p1", "ue_ip": "10.0.0.1", "teid": "0x1", "direction": "uplink"}
        outcome = pipeline.process(key, packet, gate_open=False)

        self.assertEqual("GATED_DROP", outcome["outcome"])
        self.assertEqual(1, pipeline.counters["dropped_gate_closed"])
        self.assertEqual(0, pipeline.counters["forwarded"])
        self.assertEqual([], pipeline.egress)

    def test_open_gate_forwards_via_matched_tunnel(self):
        plane, key = self._plane_with_partial_rules()
        pipeline = PacketPipeline(plane)
        packet = {"id": "p1", "ue_ip": "10.0.0.1", "teid": "0x1", "direction": "uplink"}
        outcome = pipeline.process(key, packet, gate_open=True)

        self.assertEqual("FORWARDED", outcome["outcome"])
        self.assertEqual("tun-correct", outcome["tunnel_id"])
        self.assertEqual(1, pipeline.counters["forwarded"])

    def test_closed_qer_gate_drops(self):
        plane, key = self._plane_with_partial_rules()
        plane.remove(key, "QER", "qer-old")
        plane.install(
            key, "QER", "qer-old",
            spec={"rule_id": "qer-old", "gate_status": "CLOSED"},
            version=2,
        )
        pipeline = PacketPipeline(plane)
        outcome = pipeline.process(
            key, {"id": "p1", "ue_ip": "10.0.0.1", "teid": "0x1", "direction": "uplink"}, True
        )
        self.assertEqual("QER_GATE_DROP", outcome["outcome"])
        self.assertEqual(1, pipeline.counters["dropped_qer_closed"])

    def test_no_matching_pdr_drops(self):
        plane, key = self._plane_with_partial_rules()
        pipeline = PacketPipeline(plane)
        outcome = pipeline.process(
            key, {"id": "p2", "ue_ip": "10.0.0.9", "teid": "0x999", "direction": "uplink"}, True
        )
        self.assertEqual("NO_PDR_DROP", outcome["outcome"])

    def test_idempotent_install_keeps_single_instance(self):
        plane, key = self._plane_with_partial_rules()
        before = plane.count(key)
        plane.install(
            key, "PDR", "pdr-ok", spec={"rule_id": "pdr-ok"}, version=1,
            idem_key="same-key",
        )
        plane.install(
            key, "PDR", "pdr-ok", spec={"rule_id": "pdr-ok"}, version=1,
            idem_key="same-key",
        )
        self.assertEqual(before, plane.count(key))
        self.assertEqual([], plane.duplicate_instances())
        self.assertEqual(1, sum(1 for call in plane.install_calls if call["duplicate_idempotent_call"]))


if __name__ == "__main__":
    unittest.main()
