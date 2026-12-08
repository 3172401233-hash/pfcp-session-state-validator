import unittest

from pfcp_state import analyze_scenario
from pfcp_state.simulator import build_duplicate_acceptance_scenario


def build_duplicate_records_scenario():
    """Two records share node/session identity; the second adds a new PDR."""
    base = {
        "node_id": "upf-dup-unit",
        "association": {"association_id": "assoc-dup-unit", "node_id": "upf-dup-unit", "state": "UP"},
        "sessions": [
            {
                "session_id": "sess-dup-unit",
                "pdr": [
                    {"rule_id": "pdr-a", "version": 1, "far_id": "far-a", "qer_id": "qer-a"}
                ],
                "far": [{"rule_id": "far-a", "apply_action": "FORWARD"}],
                "qer": [{"rule_id": "qer-a", "version": 1, "gate_status": "OPEN"}],
                "responses": [
                    {
                        "message_type": "SESSION_ESTABLISHMENT_RESPONSE",
                        "overall_cause": "REQUEST_ACCEPTED",
                        "rule_results": [
                            {"kind": "PDR", "rule_id": "pdr-a", "cause": "REQUEST_ACCEPTED"},
                            {"kind": "FAR", "rule_id": "far-a", "cause": "REQUEST_ACCEPTED"},
                            {"kind": "QER", "rule_id": "qer-a", "cause": "REQUEST_ACCEPTED"},
                        ],
                    }
                ],
            },
            {
                "session_id": "sess-dup-unit",
                "pdr": [
                    {"rule_id": "pdr-a", "version": 1, "far_id": "far-a", "qer_id": "qer-a"},
                    {"rule_id": "pdr-b", "version": 2, "far_id": "far-b", "qer_id": "qer-a"},
                ],
                "far": [
                    {"rule_id": "far-a", "apply_action": "FORWARD"},
                    {"rule_id": "far-b", "apply_action": "FORWARD"},
                ],
                "qer": [{"rule_id": "qer-a", "version": 2, "gate_status": "OPEN"}],
                "responses": [
                    {
                        "message_type": "SESSION_ESTABLISHMENT_RESPONSE",
                        "overall_cause": "REQUEST_ACCEPTED",
                        "rule_results": [
                            {"kind": "PDR", "rule_id": "pdr-a", "cause": "REQUEST_ACCEPTED"},
                            {"kind": "PDR", "rule_id": "pdr-b", "cause": "REQUEST_ACCEPTED"},
                            {"kind": "FAR", "rule_id": "far-a", "cause": "REQUEST_ACCEPTED"},
                            {"kind": "FAR", "rule_id": "far-b", "cause": "REQUEST_ACCEPTED"},
                            {"kind": "QER", "rule_id": "qer-a", "cause": "REQUEST_ACCEPTED", "version": 2},
                        ],
                    }
                ],
            },
        ],
    }
    return base


class DuplicateSessionTests(unittest.TestCase):
    def test_duplicate_identity_merges_to_one_session(self):
        scenario = build_duplicate_records_scenario()
        report = analyze_scenario(scenario)

        self.assertEqual(1, report["summary"]["session_count"])
        self.assertEqual(1, len(report["sessions"]))
        self.assertEqual(1, len(report["duplicate_sessions"]))
        duplicate = report["duplicate_sessions"][0]
        self.assertEqual("upf-dup-unit/sess-dup-unit", duplicate["session_key"])
        self.assertEqual(2, duplicate["duplicate_record_count"])
        self.assertEqual("MERGED_IDEMPOTENT", duplicate["resolution"])
        self.assertEqual(1, report["summary"]["duplicate_session_group_count"])
        self.assertEqual(1, report["summary"]["duplicate_record_count"])

    def test_merged_rules_are_unioned_and_deduplicated(self):
        scenario = build_duplicate_records_scenario()
        report = analyze_scenario(scenario)
        session = report["sessions"][0]

        rule_keys = [(rule["kind"], rule["rule_id"]) for rule in session["rules"]]
        self.assertEqual(
            [("PDR", "pdr-a"), ("PDR", "pdr-b"), ("FAR", "far-a"), ("FAR", "far-b"), ("QER", "qer-a")],
            rule_keys,
        )
        qer_a = next(rule for rule in session["rules"] if rule["rule_id"] == "qer-a")
        self.assertEqual(2, qer_a["desired_version"])
        self.assertEqual("HEALTHY", session["status"])
        self.assertTrue(session["traffic_gate"]["traffic_allowed"])

        missing_keys = [(item["kind"], item["rule_id"]) for item in report["missing_rules"]]
        self.assertEqual([], missing_keys)
        action_ids = [action["action_id"] for action in report["recovery_order"]]
        self.assertEqual(len(action_ids), len(set(action_ids)))

    def test_analysis_does_not_mutate_input_and_is_repeatable(self):
        scenario = build_duplicate_records_scenario()
        pdr_lengths_before = [len(record["pdr"]) for record in scenario["sessions"]]
        for _ in range(3):
            report = analyze_scenario(scenario)
            self.assertEqual(1, report["summary"]["session_count"])
        pdr_lengths_after = [len(record["pdr"]) for record in scenario["sessions"]]
        self.assertEqual(pdr_lengths_before, pdr_lengths_after)

    def test_acceptance_duplicate_scenario_passes(self):
        scenario = build_duplicate_acceptance_scenario()
        report = analyze_scenario(scenario)
        self.assertEqual(1, report["summary"]["session_count"])
        self.assertEqual(2, report["duplicate_sessions"][0]["duplicate_record_count"])
        session = report["sessions"][0]
        self.assertGreaterEqual(session["repeated_rule_result_count"], 1)


if __name__ == "__main__":
    unittest.main()
