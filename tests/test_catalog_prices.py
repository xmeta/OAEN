import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tools.catalog_prices import compare, read_catalog


ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "pilot/catalog-prices"
DEFAULT = ("sku", "price", "currency")


def run_cli(*args):
    return subprocess.run([sys.executable, str(ROOT / "tools/catalog_prices.py"), *args],
                          capture_output=True, text=True, encoding="utf-8")


class CatalogPriceTests(unittest.TestCase):
    def test_example_identifies_each_actionable_sku_and_line(self):
        run = run_cli(EXAMPLES / "approved.csv", EXAMPLES / "candidate.csv", "--json")
        self.assertEqual(run.returncode, 1, run.stderr)
        report = json.loads(run.stdout)
        self.assertEqual(report["flagged_skus"], 4)
        rows = {f["sku"]: f for f in report["findings"]}
        self.assertEqual({k: v["differences"] for k, v in rows.items()},
                         {"001-A": ["price"], "002-B": ["currency"],
                          "003-C": ["missing_sku"], "005-E": ["unexpected_sku"]})
        self.assertEqual(rows["001-A"]["candidate"], {"line": 3, "price": "120", "currency": "JPY"})
        self.assertIsNone(rows["003-C"]["candidate"])
        self.assertIsNone(rows["005-E"]["approved"])

    def test_bom_quoted_skus_reordered_rows_and_mapped_headers(self):
        with tempfile.TemporaryDirectory() as temp:
            approved = Path(temp) / "source.csv"
            candidate = Path(temp) / "candidate.csv"
            approved.write_text('sku,price,currency\n"001,青",0.100,USD\n01,5,JPY\n', encoding="utf-8-sig")
            candidate.write_text('商品,通貨,備考,単価\n01,JPY,,5.00\n"001,青",USD,,0.1\n', encoding="utf-8")
            run = run_cli(approved, candidate, "--candidate-columns", "商品", "単価", "通貨")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("Flagged SKUs: 0", run.stdout)

    def test_exact_price_and_currency_on_same_sku(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "feed.csv"
            path.write_text("sku,price,currency\nx,10000000000000000.01,USD\n")
            before = read_catalog(path, DEFAULT)
            path.write_text("sku,price,currency\nx,10000000000000000.02,CAD\n")
            after = read_catalog(path, DEFAULT)
        self.assertEqual(compare(before, after)["findings"][0]["differences"], ["price", "currency"])
        self.assertEqual(compare(before, {})["flagged_skus"], 1)
        with self.assertRaisesRegex(ValueError, "no items"):
            compare({}, after)

    def test_invalid_inputs_do_not_emit_a_partial_comparison(self):
        cases = (
            ("sku,price,currency\nx,1,USD\nx,2,USD\n", "duplicate SKU"),
            ("sku,price,price,currency\n", "selected column"),
            ("sku,price,currency\n,1,USD\n", "SKU"),
            ("sku,price,currency\nx,NaN,USD\n", "decimal"),
            ("sku,price,currency\nx,1,usd\n", "currency code"),
            ("sku,price,currency\nx,1,USD,broken\n", "columns"),
            ('sku,price,currency\n"unterminated,1,USD', "invalid UTF-8 CSV"),
        )
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "candidate.csv"
            for csv_text, expected in cases:
                with self.subTest(expected=expected):
                    path.write_text(csv_text, encoding="utf-8")
                    run = run_cli(EXAMPLES / "approved.csv", path, "--json")
                    self.assertEqual(run.returncode, 2)
                    self.assertEqual(run.stdout, "")
                    self.assertIn(expected, run.stderr)
