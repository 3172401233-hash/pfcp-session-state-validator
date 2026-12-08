import unittest

from pfcp_state import analyze_scenario
from tests.test_partial_response import build_partial_scenario


def build_restart_scenario():
    return {
        "node_id": "upf-restart",
        "association": {
            "association_id": "assoc-restart",
            "node_id": "upf-restart",
            "state": "UP",
            "restart_counter": 2,
            "previous_restart_counter": 1,
            "state_preserved": False,
        },
        "session_id": "sess-restart",
        "pdr": [
            {
                "rule_id": "pdr-1",
                "version": 1,
                "far_id": "far-1",
                "qer_id": "qer-1",
            }
        ],
        "far": [{"rule_id": "far-1", "apply_action": "FORWARD"}],
        "qer": [{"rule_id": "qer-1", "version": 2, "gate_status": "OPEN"}],
        "responses": [
            {
                "message_type": "SESSION_ESTABLISHMENT_RESPONSE",
                "overall_cause": "REQUEST_ACCEPTED",
                "rule_results": [
                    {"kind": "PDR", "rule_id": "pdr-1", "cause": "REQUEST_ACCEPTED"},
                    {"kind": "FAR", "rule_id": "far-1", "cause": "REQUEST_ACCEPTED"},
                    {"kind": "QER", "rule_id": "qer-1", "cause": "REQUEST_ACCEPTED", "version": 2},
                ],
            }
        ],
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
    }


class NodeRestartTests(unittest.TestCase):
    def test_node_restart_requires_full_session_rebuild(self):
        report = analyze_scenario(build_restart_scenario())
        association = report["associations"][0]
        session = report["sessions"][0]

        self.assertEqual("REBUILD_REQUIRED", association["restart_classification"])
        self.assertFalse(association["replayable"])
        self.assertTrue(association["rebuild_required"])
        self.assertEqual("REBUILD_REQUIRED", session["status"])
        self.assertFalse(session["complete"])
        self.assertEqual("REBUILD_REQUIRED", session["restart_classification"])

        self.assertEqual(
            {"PDR": "LOST_AFTER_RESTART", "FAR": "LOST_AFTER_RESTART", "QER": "LOST_AFTER_RESTART"},
            {item["kind"]: item["status"] for item in report["missing_rules"]},
        )

        actions = report["recovery_order"]
        self.assertEqual(
            ["ENSURE_ASSOCIATION", "REBUILD_SESSION", "VERIFY_RULES"],
            [action["action"] for action in actions],
        )
        self.assertEqual(1, actions[0]["order"])
        self.assertEqual("REBUILD", actions[0]["mode"])
        self.assertEqual("assoc-restart", actions[0]["parameters"]["association_id"])
        self.assertEqual(["ensure-association::assoc-restart"], actions[1]["depends_on"])
        self.assertEqual("FULL_SESSION_ESTABLISHMENT", actions[1]["mode"])
        self.assertIn("pdr-1", actions[1]["parameters"]["rule_ids"]["PDR"])
        self.assertIn("far-1", actions[1]["parameters"]["rule_ids"]["FAR"])
        self.assertIn("qer-1", actions[1]["parameters"]["rule_ids"]["QER"])
        self.assertEqual(
            ["rebuild::upf-restart/sess-restart"],
            actions[2]["depends_on"],
        )
        self.assertFalse(any(action["action"].startswith("INSTALL_") for action in actions))

    def test_preserved_reconnect_is_replayable(self):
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

        association = report["associations"][0]
        self.assertEqual("REPLAYABLE", association["restart_classification"])
        self.assertTrue(association["replayable"])
        self.assertFalse(association["rebuild_required"])

        actions = report["recovery_order"]
        self.assertEqual("ENSURE_ASSOCIATION", actions[0]["action"])
        self.assertEqual("REPLAY", actions[0]["mode"])
        self.assertFalse(any(action["action"] == "REBUILD_SESSION" for action in actions))

        qer_action = next(
            action
            for action in actions
            if action["action_id"] == "repair::upf-test-1/sess-partial::QER::qer-old"
        )
        self.assertIn("ensure-association::assoc-test-1", qer_action["depends_on"])
        self.assertLess(actions[0]["order"], qer_action["order"])

    def test_ambiguous_restart_defaults_to_safe_rebuild(self):
        scenario = build_restart_scenario()
        scenario["events"] = [
            {
                "type": "ASSOCIATION_RESTART",
                "node_id": "upf-restart",
                "association_id": "assoc-restart",
            }
        ]
        scenario["association"].pop("restart_counter", None)
        scenario["association"].pop("previous_restart_counter", None)
        scenario["association"].pop("state_preserved", None)
        scenario["events"][0].pop("restarted", None)
        scenario["events"][0].pop("restart_counter", None)
        scenario["events"][0].pop("previous_restart_counter", None)
        scenario["events"][0].pop("state_preserved", None)

        report = analyze_scenario(scenario)
        self.assertEqual("REBUILD_REQUIRED", report["associations"][0]["restart_classification"])
        self.assertTrue(
            any(action["action"] == "REBUILD_SESSION" for action in report["recovery_order"])
        )


if __name__ == "__main__":
    unittest.main()
