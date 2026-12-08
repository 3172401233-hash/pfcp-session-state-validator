import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "pfcp_scenario.json"


class CliTests(unittest.TestCase):
    def test_example_cli_writes_required_outputs(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            output_path = Path(temporary_directory) / "report.json"
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pfcp_state",
                    "--input",
                    str(EXAMPLE),
                    "--output",
                    str(output_path),
                ],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            report = json.loads(output_path.read_text(encoding="utf-8"))

        self.assertFalse(report["network_access"])
        self.assertIn("missing_rules", report)
        self.assertIn("blacklist_sessions", report)
        self.assertIn("recovery_order", report)

        missing_keys = {
            (item["session_id"], item["rule_id"]) for item in report["missing_rules"]
        }
        self.assertIn(("sess-shanghai-partial-001", "qer-qos-6"), missing_keys)
        self.assertIn(("sess-beijing-restart-002", "pdr-bj-001"), missing_keys)

        action_types = {action["action"] for action in report["recovery_order"]}
        self.assertIn("UPDATE_QER", action_types)
        self.assertIn("INSTALL_PDR", action_types)
        self.assertIn("REBUILD_SESSION", action_types)
        self.assertIn("QUARANTINE_SESSION", action_types)

        blacklist_ids = {session["session_id"] for session in report["blacklist_sessions"]}
        self.assertIn("sess-shanghai-blacklist-003", blacklist_ids)

    def test_cli_reads_json_from_stdin(self):
        scenario_text = EXAMPLE.read_text(encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-m", "pfcp_state", "--input", "-", "--compact"],
            cwd=str(ROOT),
            input=scenario_text,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(3, report["summary"]["session_count"])


if __name__ == "__main__":
    unittest.main()
