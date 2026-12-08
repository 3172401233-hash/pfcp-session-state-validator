import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SimulatorCliTests(unittest.TestCase):
    def test_simulator_module_runs_acceptance_and_exits_zero(self):
        result = subprocess.run(
            [sys.executable, "-m", "pfcp_state.simulator", "--compact"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["all_invariants_passed"])
        self.assertEqual(3, report["summary"]["scenario_count"])
        self.assertLessEqual(report["summary"]["max_measured_first_packet_ms"], 2000)

    def test_main_cli_simulate_flag(self):
        result = subprocess.run(
            [sys.executable, "-m", "pfcp_state", "--simulate"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["all_invariants_passed"])

    def test_simulator_input_scenario(self):
        scenario_path = ROOT / "examples" / "pfcp_acceptance_scenario.json"
        if not scenario_path.exists():
            self.skipTest("acceptance example scenario not present")
        result = subprocess.run(
            [sys.executable, "-m", "pfcp_state.simulator", "--input", str(scenario_path)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["passed"], report["invariants"])


if __name__ == "__main__":
    unittest.main()
