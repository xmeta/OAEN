"""Run the OAEN single-host catalog worker against a private SQLite ledger."""
import argparse
from contextlib import closing
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

from catalog_prices import Item, compare, read_catalog

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "implementation/runtime"))
from oaen_runtime.executor import Executor, UncertainExecution
from oaen_runtime.kernel import Kernel, Rejected, RemoteEvidence

PROVIDER = "local-catalog-v1"
COLUMNS = ("sku", "price", "currency")


class LocalCatalog:
    def __init__(self, path):
        self.path = path.resolve()

    def connect(self):
        return sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=10)

    def submit(self, request):
        body = json.loads(request.body)
        inputs = body["payload"]
        def items(name):
            return {sku: Item(row["line"], Decimal(row["price"]), row["currency"])
                    for sku, row in inputs[name].items()}
        report = json.dumps(compare(items("approved"), items("candidate")), sort_keys=True)
        with closing(self.connect()) as db, db:
            db.execute("PRAGMA synchronous=EXTRA")
            db.execute("BEGIN IMMEDIATE")
            generation, = db.execute("SELECT generation FROM policy WHERE id=1").fetchone()
            if generation != request.generation:
                raise Rejected("STALE_GENERATION")
            action = db.execute(
                "SELECT provider, operation_key, request_hash, generation, state, amount "
                "FROM effects WHERE operation_id=?", (request.operation_id,)
            ).fetchone()
            if (action != (PROVIDER, request.operation_key, request.request_hash,
                           request.generation, "SUBMITTED", 1)
                    or request.provider != PROVIDER
                    or hashlib.sha256(request.body).hexdigest() != request.request_hash):
                raise Rejected("UNAUTHORIZED_CATALOG_DISPATCH")
            db.execute("CREATE TABLE IF NOT EXISTS catalog_results "
                       "(operation_key TEXT PRIMARY KEY, request_hash TEXT NOT NULL, report TEXT NOT NULL)")
            db.execute("INSERT INTO catalog_results VALUES (?, ?, ?)",
                       (request.operation_key, request.request_hash, report))
        return self.lookup(request)

    def result(self, key, digest):
        with closing(self.connect()) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='catalog_results'").fetchone():
                return None
            row = db.execute("SELECT report FROM catalog_results WHERE operation_key=? AND request_hash=?",
                             (key, digest)).fetchone()
            return row[0] if row else None

    def lookup(self, operation):
        report = self.result(operation.operation_key, operation.request_hash)
        if report is None:
            # UNKNOWN fences future local writes. Recheck absence under the
            # same database lock before issuing negative terminal evidence.
            with closing(self.connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                action = db.execute(
                    "SELECT provider, operation_key, request_hash, state "
                    "FROM effects WHERE operation_id=?", (operation.operation_id,)
                ).fetchone()
                generation, = db.execute("SELECT generation FROM policy WHERE id=1").fetchone()
                if (generation != operation.generation or
                        action != (PROVIDER, operation.operation_key,
                                   operation.request_hash, "UNKNOWN")):
                    return None
                exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                    "AND name='catalog_results'").fetchone()
                row = db.execute("SELECT report FROM catalog_results WHERE operation_key=?",
                                 (operation.operation_key,)).fetchone() if exists else None
                if row is None:
                    return RemoteEvidence(PROVIDER, operation.operation_key,
                                          operation.request_hash, "NOT_EXECUTED", 0,
                                          "local-fenced-absence-v1")
                return None
        reference = hashlib.sha256(report.encode()).hexdigest()
        return RemoteEvidence(PROVIDER, operation.operation_key, operation.request_hash, "CONFIRMED", 1, reference)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init")
    init.add_argument("--credits", type=int, default=100)
    sub.add_parser("status")
    sub.add_parser("economy")
    audit = sub.add_parser("audit")
    audit.add_argument("job")
    receipt = sub.add_parser("receipt")
    receipt.add_argument("job")
    receipt.add_argument("--key-file", type=Path, required=True)
    receipt.add_argument("--expires-at", type=int, required=True)
    receipt.add_argument("--store", action="store_true", help="Persist one immutable receipt per operation")
    run = sub.add_parser("run")
    run.add_argument("job")
    run.add_argument("approved", type=Path)
    run.add_argument("candidate", type=Path)
    show = sub.add_parser("result")
    show.add_argument("job")
    args = parser.parse_args()
    if args.command == "init":
        kernel = Kernel.bootstrap(args.db, balance=args.credits, reserve=0, per_action=1,
                                  per_day=args.credits, providers=[PROVIDER])
        return kernel.snapshot()
    kernel = Kernel(args.db)
    if args.command == "status":
        return kernel.snapshot()
    if args.command == "economy":
        return kernel.economic_snapshot()
    if args.command in ("audit", "receipt"):
        root, action, events = kernel.operation_audit(args.job)
        for event in events:
            event["detail"] = json.loads(event["detail"])
        payload = {"schema": "oaen.local-operation-audit.v1",
                   "basis": "local_ledger", "unit": "local_credit",
                   "operation": action, "events": events}
        if args.command == "audit":
            return payload
        import time
        from oaen_runtime.receipts import ReceiptContext, seal_receipt, open_receipt
        if args.expires_at <= int(time.time()):
            raise ValueError("receipt expiry must be in the future")
        if action["state"] not in ("CONFIRMED", "NOT_EXECUTED", "CANCELLED"):
            raise ValueError("receipt requires a terminal operation")
        context = ReceiptContext("oaen.local-operation-audit.v1", root,
                                 action["operation_key"], "local-audit")
        key = args.key_file.read_bytes()
        if not args.store:
            return seal_receipt(payload, key, context, args.expires_at)
        with closing(LocalCatalog(args.db).connect()) as db, db:
            db.execute("PRAGMA synchronous=EXTRA")
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS local_receipts "
                       "(operation_key TEXT PRIMARY KEY, envelope TEXT NOT NULL)")
            row = db.execute("SELECT envelope FROM local_receipts WHERE operation_key=?",
                             (action["operation_key"],)).fetchone()
            if row:
                envelope = json.loads(row[0])
                if (envelope["header"]["expires_at"] != args.expires_at or
                        open_receipt(envelope, key, context, now=int(time.time())) != payload):
                    raise ValueError("stored receipt conflicts with requested snapshot or expiry")
                return envelope
            envelope = seal_receipt(payload, key, context, args.expires_at)
            db.execute("INSERT INTO local_receipts VALUES (?, ?)",
                       (action["operation_key"], json.dumps(envelope, sort_keys=True)))
            return envelope
    generation = kernel.snapshot()["generation"]
    if args.command == "run" and generation == 0:
        generation = kernel.acquire_generation(expected=0)
    adapter = LocalCatalog(args.db)
    executor = Executor(kernel, {PROVIDER: adapter})
    if args.command == "run":
        payload = {}
        for name in ("approved", "candidate"):
            data = read_catalog(getattr(args, name), COLUMNS)
            if name == "approved" and not data:
                raise ValueError("approved price list contains no items")
            payload[name] = {sku: item.record() for sku, item in data.items()}
        action = kernel.prepare(args.job, PROVIDER, payload, 1, generation)
        if action["state"] == "PREPARED":
            action = executor.execute(args.job, payload, generation)
    else:
        action = kernel.get(args.job)
    if action["state"] in ("UNKNOWN", "SUBMITTED"):
        action = executor.reconcile(args.job, generation)
    result = {"job": args.job, "state": action["state"]}
    if action["state"] == "CONFIRMED":
        report = adapter.result(action["operation_key"], action["request_hash"])
        if report is None:
            raise ValueError("confirmed job is missing its durable report")
        evidence = RemoteEvidence(PROVIDER, action["operation_key"], action["request_hash"], "CONFIRMED",
                                  1, hashlib.sha256(report.encode()).hexdigest())
        kernel.resolve(args.job, generation, evidence)
        result["report"] = json.loads(report)
    return result


if __name__ == "__main__":
    try:
        outcome = main()
        print(json.dumps(outcome, indent=2))
        sys.exit(1 if "state" in outcome and outcome["state"] != "CONFIRMED" else 0)
    except (ValueError, OSError, sqlite3.Error, UncertainExecution) as error:
        sys.exit(f"OAEN: {error}")
