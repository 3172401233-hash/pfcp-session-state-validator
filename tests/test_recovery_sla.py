import unittest

from pfcp_state import analyze_scenario
from pfcp_state.models import SLA_FIRST_PACKET_LIMIT_MS
from tests.test_partial_response import build_partial_scenario
from tests.test_node_restart import build_restart_scenario


class RecoverySlaTests(unittest.TestCase):
    def test_partial_replay_sla_critical_path_within_limit(self):
        scenario = build_partial_scenario()
        scenario["events"] = [
            {
                "type": "ASSOCIATION_RECONNECTED",
                "node_id": "upf-test-1",
                "association_id": "assoc-test-1",
                "restarted": False,
                "state_preserved": True,
            }
        ]
        report = analyze_scenario(scenario)
        sla = report["recovery_sla"]

        self.assertEqual(2000, sla["limit_ms"])
        self.assertAlmostEqual(2.0, sla["limit_seconds"])
        self.assertTrue(sla["all_estimated_within_sla"])

        entry = next(
            item for item in sla["per_session"] if item["session_key"] == "upf-test-1/sess-partial"
        )
        self.assertEqual("IDEMPOTENT_REPLAY", entry["recovery_mode"])
        self.assertIsNotNone(entry["estimated_first_packet_ms"])
        self.assertLessEqual(entry["estimated_first_packet_ms"], SLA_FIRST_PACKET_LIMIT_MS)
        self.assertTrue(entry["sla_met"])
        self.assertIn("verify::upf-test-1/sess-partial", entry["critical_path"])
        self.assertIn("ensure-association::assoc-test-1", entry["critical_path"])
        # Dependency ordering must put QER repair before the dependent PDR repair.
        path = entry["critical_path"]
        qer_index = next(i for i, aid in enumerate(path) if aid.endswith("QER::qer-old"))
        pdr_index = next(i for i, aid in enumerate(path) if aid.endswith("PDR::pdr-bad"))
        self.assertLess(qer_index, pdr_index)

    def test_restart_rebuild_sla_includes_association_rebuild_verify(self):
        report = analyze_scenario(build_restart_scenario())
        sla = report["recovery_sla"]
        entry = next(
            item for item in sla["per_session"] if item["session_key"] == "upf-restart/sess-restart"
        )
        self.assertEqual("FULL_REBUILD", entry["recovery_mode"])
        self.assertTrue(entry["sla_met"])
        self.assertLessEqual(entry["estimated_first_packet_ms"], 2000)
        self.assertEqual(
            [
                "ensure-association::assoc-restart",
                "rebuild::upf-restart/sess-restart",
                "verify::upf-restart/sess-restart",
            ],
            entry["critical_path"],
        )

    def test_blacklisted_session_has_no_automatic_sla(self):
        scenario = build_partial_scenario()
        scenario["recovery_attempts"] = 3
        scenario["policy"] = {"max_recovery_attempts": 3}
        report = analyze_scenario(scenario)
        entry = report["recovery_sla"]["per_session"][0]

        self.assertEqual("QUARANTINE_MANUAL", entry["recovery_mode"])
        self.assertIsNone(entry["estimated_first_packet_ms"])
        self.assertIsNone(entry["sla_met"])

    def test_healthy_session_needs_zero_recovery_time(self):
        scenario = {
            "node_id": "upf-sla-ok",
            "association": {"association_id": "assoc-sla-ok", "node_id": "upf-sla-ok", "state": "UP"},
            "session_id": "sess-sla-ok",
            "pdr": [{"rule_id": "p1", "far_id": "f1", "qer_id": "q1"}],
            "far": [{"rule_id": "f1", "apply_action": "FORWARD"}],
            "qer": [{"rule_id": "q1", "gate_status": "OPEN"}],
            "responses": [
                {
                    "overall_cause": "REQUEST_ACCEPTED",
                    "rule_results": [
                        {"kind": "PDR", "rule_id": "p1", "cause": "REQUEST_ACCEPTED"},
                        {"kind": "FAR", "rule_id": "f1", "cause": "REQUEST_ACCEPTED"},
                        {"kind": "QER", "rule_id": "q1", "cause": "REQUEST_ACCEPTED"},
                    ],
                }
            ],
        }
        report = analyze_scenario(scenario)
        entry = report["recovery_sla"]["per_session"][0]
        self.assertEqual("NONE_ALREADY_HEALTHY", entry["recovery_mode"])
        self.assertEqual(0, entry["estimated_first_packet_ms"])
        self.assertTrue(entry["sla_met"])

    def test_custom_sla_limit_and_durations_are_honored(self):
        scenario = build_restart_scenario()
        scenario["policy"] = {
            "recovery_sla_limit_ms": 1000,
            "step_durations_ms": {"ENSURE_ASSOCIATION": 900, "REBUILD_SESSION": 500, "VERIFY_RULES": 100},
        }
        report = analyze_scenario(scenario)
        sla = report["recovery_sla"]
        self.assertEqual(1000, sla["limit_ms"])
        entry = sla["per_session"][0]
        # 900 + 500 + 100 verify + 15 gate = 1515 ms > 1000 ms.
        self.assertEqual(1515, entry["estimated_first_packet_ms"])
        self.assertFalse(entry["sla_met"])
        self.assertFalse(sla["all_estimated_within_sla"])


if __name__ == "__main__":
    unittest.main()
