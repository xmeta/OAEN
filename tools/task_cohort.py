"""Summarize the unit economics of one agent's task cohort from local records."""

import argparse
from collections import Counter
from datetime import date
import json
from pathlib import Path


COST_FIELDS = (
    "compute", "api", "storage", "verification", "payment",
    "security", "coordination", "protocol_overhead",
)
SOURCES = ("external", "related_party", "unclassified", "subsidy", "restricted")


def require_fields(value, names, where):
    if not isinstance(value, dict) or set(value) != set(names):
        raise ValueError(f"{where} requires exactly: {', '.join(names)}")


def label(value, where):
    if not isinstance(value, str) or not value or value.strip() != value:
        raise ValueError(f"{where} must be nonempty text without surrounding whitespace")
    return value


def units(value, where):
    if type(value) is not int or value < 0:
        raise ValueError(f"{where} must be a nonnegative integer in the stated unit")
    return value


def costs(value, where):
    require_fields(value, COST_FIELDS, where)
    return {key: units(value[key], f"{where}.{key}") for key in COST_FIELDS}


def summarize(data):
    require_fields(data, ("schema", "basis", "agent", "vertical", "cohort", "as_of", "unit",
                          "shared_costs", "tasks"), "input")
    if data["schema"] != "oaen-task-cohort/1":
        raise ValueError("unsupported input schema")
    if data["basis"] not in ("synthetic", "operator_reported"):
        raise ValueError("basis must be synthetic or operator_reported")
    scope = {key: label(data[key], key) for key in ("agent", "vertical", "cohort", "unit")}
    cutoff = label(data["as_of"], "as_of")
    try:
        canonical_date = date.fromisoformat(cutoff).isoformat()
    except ValueError:
        canonical_date = None
    if canonical_date != cutoff:
        raise ValueError("as_of must be a calendar date in YYYY-MM-DD format")
    scope["as_of"] = cutoff
    if not isinstance(data["tasks"], list):
        raise ValueError("tasks must be a list")

    total_costs = costs(data["shared_costs"], "shared_costs")
    revenue = {source: {"gross": 0, "refunded": 0, "net": 0} for source in SOURCES}
    paid_tasks = Counter()
    task_ids = set()
    settlement_ids = set()
    for i, task in enumerate(data["tasks"]):
        where = f"tasks[{i}]"
        require_fields(task, ("task_id", "costs", "settlement"), where)
        task_id = label(task["task_id"], f"{where}.task_id")
        if task_id in task_ids:
            raise ValueError(f"duplicate task_id at {where}")
        task_ids.add(task_id)
        for key, value in costs(task["costs"], f"{where}.costs").items():
            total_costs[key] += value

        settlement = task["settlement"]
        if settlement is None:
            continue
        require_fields(settlement, ("finality_ref", "payer_group", "source", "gross", "refunded"),
                       f"{where}.settlement")
        ref = label(settlement["finality_ref"], f"{where}.finality_ref")
        if ref in settlement_ids:
            raise ValueError(f"duplicate finality_ref at {where}")
        settlement_ids.add(ref)
        payer = label(settlement["payer_group"], f"{where}.payer_group")
        source = settlement["source"]
        if source not in SOURCES:
            raise ValueError(f"{where}.source must be one of {', '.join(SOURCES)}")
        gross = units(settlement["gross"], f"{where}.gross")
        refunded = units(settlement["refunded"], f"{where}.refunded")
        if gross == 0 or refunded > gross:
            raise ValueError(f"{where} requires positive gross and refunded <= gross")
        net = gross - refunded
        revenue[source]["gross"] += gross
        revenue[source]["refunded"] += refunded
        revenue[source]["net"] += net
        if source == "external" and net > 0:
            paid_tasks[payer] += 1

    operating_cost = sum(total_costs.values())
    return {
        "schema": "oaen-task-cohort-report/1",
        "basis": data["basis"],
        **scope,
        "tasks": len(task_ids),
        "external_paid_tasks": sum(paid_tasks.values()),
        "external_payer_groups": len(paid_tasks),
        "repeat_external_payer_groups": sum(count >= 2 for count in paid_tasks.values()),
        "receipts_by_source": revenue,
        "costs_by_category": total_costs,
        "total_operating_cost": operating_cost,
        "net_external_revenue_less_cost": revenue["external"]["net"] - operating_cost,
    }


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="local oaen-task-cohort/1 JSON file")
    args = parser.parse_args()
    try:
        data = json.loads(args.input.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_fields)
        report = summarize(data)
    except (OSError, ValueError) as error:
        parser.exit(2, f"Invalid cohort: {error}\n")
    print(json.dumps(report, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
