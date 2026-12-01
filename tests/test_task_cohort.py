import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tools.task_cohort import SOURCES, summarize


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "pilot/core-pilot/task-cohort.example.json"
CLI = ROOT / "tools/task_cohort.py"


def example():
    return json.loads(SAMPLE.read_text(encoding="utf-8"))


class TaskCohortTests(unittest.TestCase):
    def test_cli_reports_net_demand_and_all_costs(self):
        completed = subprocess.run([sys.executable, str(CLI), str(SAMPLE)],
                                   check=True, capture_output=True, text=True)
        report = json.loads(completed.stdout)
        self.assertEqual(report["basis"], "synthetic")
        self.assertEqual(report["as_of"], "2026-09-30")
        self.assertEqual(report["tasks"], 5)
        self.assertEqual(report["external_paid_tasks"], 2)
        self.assertEqual(report["external_payer_groups"], 1)
        self.assertEqual(report["repeat_external_payer_groups"], 1)
        self.assertEqual(report["receipts_by_source"]["external"],
                         {"gross": 2500, "refunded": 700, "net": 1800})
        self.assertEqual(report["receipts_by_source"]["subsidy"]["net"], 1500)
        self.assertEqual(report["total_operating_cost"], 1200)
        self.assertEqual(report["net_external_revenue_less_cost"], 600)

    def test_each_nonexternal_source_is_reported_separately(self):
        for source in SOURCES:
            if source == "external":
                continue
            with self.subTest(source=source):
                data = example()
                data["tasks"][1]["settlement"]["source"] = source
                report = summarize(data)
                expected = 2300 if source == "subsidy" else 800
                self.assertEqual(report["receipts_by_source"][source]["net"], expected)
                self.assertEqual(report["net_external_revenue_less_cost"], -200)
                self.assertEqual(report["repeat_external_payer_groups"], 0)

    def test_empty_cohort_keeps_shared_cost(self):
        data = example()
        data["tasks"] = []
        result = summarize(data)
        self.assertEqual(result["net_external_revenue_less_cost"], -200)
        self.assertEqual(result["external_payer_groups"], 0)

    def test_duplicate_references_are_rejected(self):
        for field in ("task_id", "finality_ref"):
            with self.subTest(field=field):
                data = example()
                a, b = data["tasks"][:2]
                if field == "finality_ref":
                    a, b = a["settlement"], b["settlement"]
                b[field] = a[field]
                with self.assertRaisesRegex(ValueError, field):
                    summarize(data)

    def test_invalid_amounts_and_unknown_sources_are_rejected(self):
        for field, value in [("gross", True), ("gross", 1.5), ("gross", -1),
                             ("refunded", 1201), ("source", "unknown")]:
            with self.subTest(field=field, value=value):
                data = example()
                data["tasks"][0]["settlement"][field] = value
                with self.assertRaises(ValueError):
                    summarize(data)

    def test_missing_cost_is_not_assumed_to_be_zero(self):
        data = example()
        del data["tasks"][-1]["costs"]["security"]
        with self.assertRaisesRegex(ValueError, "costs"):
            summarize(data)

    def test_refund_cutoff_must_be_a_calendar_date(self):
        data = example()
        data["as_of"] = "2026-09-31"
        with self.assertRaisesRegex(ValueError, "as_of"):
            summarize(data)

    def test_duplicate_json_keys_fail_without_a_partial_report(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.json"
            path.write_text('{"tasks": [], "tasks": []}', encoding="utf-8")
            result = subprocess.run([sys.executable, str(CLI), str(path)],
                                    capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("duplicate JSON field", result.stderr)
        self.assertEqual(result.stdout, "")
