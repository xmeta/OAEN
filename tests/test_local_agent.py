import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "pilot/catalog-prices"


class LocalAgentTest(unittest.TestCase):
    def test_separate_processes_share_results_budget_and_job_identity(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "agent.sqlite"

            def invoke(*args, success=True):
                result = subprocess.run([sys.executable, ROOT / "tools/oaen.py", "--db", db, *args],
                                        text=True, capture_output=True)
                if success:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    return json.loads(result.stdout)
                self.assertNotEqual(result.returncode, 0)
                return result.stderr

            inputs = [SAMPLE / "approved.csv", SAMPLE / "candidate.csv"]
            invoke("init", "--credits", "1")
            result = invoke("run", "job", *inputs)
            self.assertEqual(result["state"], "CONFIRMED")
            self.assertEqual(result["report"]["flagged_skus"], 4)
            self.assertEqual(invoke("result", "job"), result)
            self.assertEqual(invoke("run", "job", *inputs), result)
            self.assertIn("CONFLICT", invoke("run", "job", *reversed(inputs), success=False))
            invoke("run", "another", *inputs, success=False)
            self.assertEqual(invoke("status")["spent"], 1)
            with sqlite3.connect(db) as conn:
                conn.execute("UPDATE catalog_results SET report='{}'")
            conn.close()
            self.assertIn("CONFLICTING_TERMINAL_EVIDENCE", invoke("result", "job", success=False))
