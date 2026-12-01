"""Compare a candidate catalog CSV with its approved price list, locally."""

import argparse
import csv
from dataclasses import dataclass
from decimal import Decimal
import json
from pathlib import Path
import re
import sys


@dataclass(frozen=True)
class Item:
    line: int
    price: Decimal
    currency: str

    def record(self):
        return {"line": self.line, "price": format(self.price, "f"), "currency": self.currency}


def read_catalog(path, columns):
    items = {}
    if len(set(columns)) != 3:
        raise ValueError(f"{path}: choose three distinct columns")
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.reader(stream, strict=True)
        try:
            header = next(reader, [])
            if any(header.count(col) != 1 for col in columns):
                raise ValueError(f"{path}: each selected column must occur once: {columns}")
            sku_index, price_index, currency_index = [header.index(col) for col in columns]
            for row in reader:
                if not row:
                    continue
                line = reader.line_num
                if len(row) != len(header):
                    raise ValueError(f"{path}:{line}: expected {len(header)} columns, got {len(row)}")
                sku, price, currency = row[sku_index], row[price_index], row[currency_index]
                if not sku or sku != sku.strip() or not sku.isprintable():
                    raise ValueError(f"{path}:{line}: SKU must be visible text without outer spaces")
                if sku in items:
                    raise ValueError(f"{path}:{line}: duplicate SKU {sku!r}, first at line {items[sku].line}")
                if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", price):
                    raise ValueError(f"{path}:{line}: price must be an unsigned decimal amount")
                if not re.fullmatch(r"[A-Z]{3}", currency):
                    raise ValueError(f"{path}:{line}: expected a three-letter uppercase currency code")
                items[sku] = Item(line, Decimal(price), currency)
        except (csv.Error, UnicodeError) as error:
            raise ValueError(f"{path}: invalid UTF-8 CSV near line {reader.line_num}: {error}") from error
    return items


def compare(approved, candidate):
    if not approved:
        raise ValueError("approved price list contains no items")
    findings = []

    def add(sku, fields, before, after):
        findings.append({"sku": sku, "differences": fields,
                         "approved": before.record() if before else None,
                         "candidate": after.record() if after else None})

    for sku, before in approved.items():
        after = candidate.get(sku)
        if after is None:
            add(sku, ["missing_sku"], before, None)
            continue
        fields = []
        if before.price != after.price:
            fields.append("price")
        if before.currency != after.currency:
            fields.append("currency")
        if fields:
            add(sku, fields, before, after)
    for sku, after in candidate.items():
        if sku not in approved:
            add(sku, ["unexpected_sku"], None, after)

    return {"schema": "oaen-catalog-price-check/1", "approved_items": len(approved),
            "candidate_items": len(candidate), "flagged_skus": len(findings), "findings": findings}


def describe(record):
    if record is None:
        return "absent"
    return f"{record['price']} {record['currency']} (line {record['line']})"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("approved", type=Path)
    parser.add_argument("candidate", type=Path)
    for role in ("approved", "candidate"):
        parser.add_argument(f"--{role}-columns", nargs=3, metavar=("SKU", "PRICE", "CURRENCY"),
                            default=("sku", "price", "currency"), help=f"column names in the {role} CSV")
    parser.add_argument("--json", action="store_true", help="write the complete machine-readable report")
    args = parser.parse_args()
    try:
        approved = read_catalog(args.approved, args.approved_columns)
        candidate = read_catalog(args.candidate, args.candidate_columns)
        report = compare(approved, candidate)
    except (OSError, ValueError) as error:
        parser.exit(2, f"Input error: {error}\n")
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        sys.stdout.reconfigure(errors="backslashreplace")
        print(f"Approved: {len(approved)} | Candidate: {len(candidate)} | Flagged SKUs: {report['flagged_skus']}")
        for row in report["findings"]:
            print(f"{row['sku']!r} [{', '.join(row['differences'])}] "
                  f"approved: {describe(row['approved'])} | candidate: {describe(row['candidate'])}")
    return 1 if report["findings"] else 0


if __name__ == "__main__":
    sys.exit(main())
