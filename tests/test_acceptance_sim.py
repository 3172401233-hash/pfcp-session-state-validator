import unittest

from pfcp_state.simulator import (
    build_duplicate_acceptance_scenario,
    build_partial_acceptance_scenario,
    build_restart_acceptance_scenario,
    run_acceptance_simulation,
    run_duplicate_scenario,
    run_partial_scenario,
    run_restart_scenario,
    simulate_scenario,
)


class AcceptanceSimulationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = run_acceptance_simulation()

    def test_all_three_acceptance_scenarios_pass_all_invariants(self):
        report = self.report
        self.assertTrue(report["all_invariants_passed"], report["scenarios"])
        names = [scenario["scenario"] for scenario in report["scenarios"]]
        self.assertEqual(["partial_response", "duplicate_session", "node_restart"], names)
        self.assertEqual(
            report["summary"]["invariant_checks"],
            report["summary"]["invariant_checks_passed"],
        )

    def test_first_packet_available_within_two_seconds(self):
        summary = self.report["summary"]
        times = summary["first_packet_available_ms"]
        self.assertLessEqual(times["partial_response"], 2000)
        self.assertLessEqual(times["node_restart"], 2000)
        self.assertLessEqual(summary["max_measured_first_packet_ms"], 2000)
        self.assertTrue(summary["sla_all_met"])

    def test_partial_scenario_zero_traffic_and_correct_tunnels(self):
        result = run_partial_scenario(build_partial_acceptance_scenario())
        self.assertTrue(result["passed"], [i for i in result["invariants"] if not i["passed"]])
        metrics = result["metrics"]
        self.assertEqual(0, metrics["incident_counters"]["forwarded"])
        self.assertEqual(20, metrics["incident_counters"]["dropped_gate_closed"])
        self.assertEqual(20, metrics["healthy_counters"]["forwarded"])
        self.assertEqual(20, metrics["post_recovery_counters"]["forwarded"])
        self.assertLessEqual(metrics["measured_first_packet_ms"], 2000)
        self.assertEqual(5, metrics["rule_count_after_recovery"])
        self.assertEqual(0, metrics["duplicate_rule_instances"])

    def test_duplicate_scenario_no_duplicate_rules_or_throughput_loss(self):
        result = run_duplicate_scenario(build_duplicate_acceptance_scenario())
        self.assertTrue(result["passed"], [i for i in result["invariants"] if not i["passed"]])
        metrics = result["metrics"]
        self.assertEqual(1, metrics["canonical_session_count"])
        self.assertEqual(3, metrics["rule_count"])
        self.assertEqual(0, metrics["duplicate_rule_instances"])
        self.assertEqual(30, metrics["forwarded_packets"])
        self.assertGreaterEqual(metrics["throughput_ratio"], 0.99)

    def test_restart_scenario_no_stale_tunnel_and_fast_rebuild(self):
        result = run_restart_scenario(build_restart_acceptance_scenario())
        self.assertTrue(result["passed"], [i for i in result["invariants"] if not i["passed"]])
        metrics = result["metrics"]
        self.assertEqual(0, metrics["outage_counters"]["forwarded"])
        self.assertEqual(40, metrics["outage_counters"]["dropped_gate_closed"])
        self.assertEqual(40, metrics["post_recovery_counters"]["forwarded"])
        self.assertLessEqual(metrics["measured_first_packet_ms"], 2000)
        self.assertEqual(3, metrics["rule_count_after_rebuild"])
        self.assertEqual(0, metrics["duplicate_rule_instances"])
        self.assertNotIn("tun-stale-wrong", metrics["used_tunnels"])
        self.assertNotIn("tun-old-restored", metrics["used_tunnels"])
        self.assertGreaterEqual(metrics["throughput_ratio"], 0.95)

    def test_generic_scenario_executor_runs_plan(self):
        scenario = build_restart_acceptance_scenario()
        result = simulate_scenario(scenario)
        self.assertTrue(result["passed"], result["invariants"])
        self.assertEqual(3, result["data_plane_rule_count"])
        self.assertTrue(result["gate_state"]["upf-restart/sess-restart"])

    def test_simulation_report_is_json_serializable(self):
        import json

        rendered = json.dumps(self.report, ensure_ascii=False)
        self.assertIn("partial_response", rendered)
        self.assertIn("node_restart", rendered)


if __name__ == "__main__":
    unittest.main()
