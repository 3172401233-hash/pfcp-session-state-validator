import unittest

from pfcp_state import analyze_scenario


def build_partial_scenario():
    return {
        "node_id": "upf-test-1",
        "association": {
            "association_id": "assoc-test-1",
            "node_id": "upf-test-1",
            "state": "UP",
        },
        "session_id": "sess-partial",
        "priority": 100,
        "pdr": [
            {
                "rule_id": "pdr-ok",
                "version": 1,
                "far_id": "far-ok",
                "qer_id": "qer-old",
            },
            {
                "rule_id": "pdr-bad",
                "version": 1,
                "far_id": "far-bad",
                "qer_id": "qer-old",
            },
        ],
        "far": [
            {"rule_id": "far-ok", "apply_action": "FORWARD"},
            {"rule_id": "far-bad", "apply_action": "FORWARD"},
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
                    {
                        "kind": "QER",
                        "rule_id": "qer-old",
                        "cause": "RESOURCE_LIMIT",
                        "ok": False,
                    },
                    {
                        "kind": "PDR",
                        "rule_id": "pdr-bad",
                        "cause": "TEMPORARY_FAILURE",
                        "ok": False,
                    },
                ],
            }
        ],
        "observed": {
            "qer": [
                {
                    "rule_id": "qer-old",
                    "version": 1,
                    "active": True,
                    "maximum_bitrate_downlink": 2000000,
                }
            ]
        },
    }


class PartialResponseTests(unittest.TestCase):
    def test_accepted_session_with_failed_rules_is_not_success(self):
        report = analyze_scenario(build_partial_scenario())
        session = report["sessions"][0]

        self.assertIs(True, session["establishment_accepted"])
        self.assertEqual("PARTIAL", session["status"])
        self.assertFalse(session["complete"])
        self.assertEqual(1, report["summary"]["partial_session_count"])
        self.assertEqual(0, report["summary"]["healthy_session_count"])
        self.assertEqual("DEGRADED", report["summary"]["overall_status"])

    def test_missing_and_stale_rules_are_reported(self):
        report = analyze_scenario(build_partial_scenario())
        missing = {
            (item["kind"], item["rule_id"]): item for item in report["missing_rules"]
        }

        failed_pdr = missing[("PDR", "pdr-bad")]
        self.assertEqual(("PDR", "pdr-bad", "FAILED"), (failed_pdr["kind"], failed_pdr["rule_id"], failed_pdr["status"]))
        self.assertEqual("MISSING", missing[("FAR", "far-bad")]["status"])
        stale_qer = missing[("QER", "qer-old")]
        self.assertEqual("STALE_VERSION", stale_qer["status"])
        self.assertEqual(2, stale_qer["desired_version"])
        self.assertEqual(1, stale_qer["current_version"])
        self.assertIs(True, stale_qer["active"])

        session = report["sessions"][0]
        installed_pdr = next(rule for rule in session["rules"] if rule["rule_id"] == "pdr-ok")
        self.assertEqual("INSTALLED", installed_pdr["status"])
        self.assertTrue(
            any(
                issue["pdr_id"] == "pdr-ok"
                and issue["dependency_kind"] == "QER"
                and issue["issue"] == "DEPENDENCY_STALE_VERSION"
                for issue in session["dependency_issues"]
            )
        )

    def test_recovery_order_respects_qer_far_pdr_dependencies(self):
        report = analyze_scenario(build_partial_scenario())
        actions = report["recovery_order"]
        by_id = {action["action_id"]: action for action in actions}

        qer_action_id = "repair::upf-test-1/sess-partial::QER::qer-old"
        far_action_id = "repair::upf-test-1/sess-partial::FAR::far-bad"
        pdr_action_id = "repair::upf-test-1/sess-partial::PDR::pdr-bad"

        positions = {
            action_id: next(index for index, action in enumerate(actions) if action["action_id"] == action_id)
            for action_id in (qer_action_id, far_action_id, pdr_action_id)
        }
        self.assertLess(positions[qer_action_id], positions[far_action_id])
        self.assertLess(positions[far_action_id], positions[pdr_action_id])

        pdr_action = by_id[pdr_action_id]
        self.assertEqual("INSTALL_PDR", pdr_action["action"])
        self.assertIn(qer_action_id, pdr_action["depends_on"])
        self.assertIn(far_action_id, pdr_action["depends_on"])
        self.assertEqual("UPDATE_QER", by_id[qer_action_id]["action"])
        self.assertEqual("INSTALL_FAR", by_id[far_action_id]["action"])
        self.assertNotIn("REBUILD_SESSION", [action["action"] for action in actions])

        verify_action = next(action for action in actions if action["action"] == "VERIFY_RULES")
        self.assertEqual(actions[-1]["action_id"], verify_action["action_id"])

    def test_repeated_unresolved_failures_blacklist_session(self):
        scenario = build_partial_scenario()
        scenario["recovery_attempts"] = 3
        scenario["policy"] = {"max_recovery_attempts": 3}

        report = analyze_scenario(scenario)
        self.assertEqual(1, len(report["blacklist_sessions"]))
        blacklist = report["blacklist_sessions"][0]
        self.assertEqual("sess-partial", blacklist["session_id"])
        self.assertIn("RECOVERY_ATTEMPTS_EXHAUSTED:3>=3", blacklist["reasons"])
        self.assertEqual(["QUARANTINE_SESSION"], [action["action"] for action in report["recovery_order"]])
        self.assertEqual(1, report["summary"]["blacklisted_session_count"])


if __name__ == "__main__":
    unittest.main()
