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
            audit = invoke("audit", "job")
            self.assertEqual(audit["unit"], "local_credit")
            self.assertEqual(audit["operation"]["state"], "CONFIRMED")
            self.assertEqual([e["kind"] for e in audit["events"]],
                             ["PREPARED", "SUBMITTED", "CONFIRMED"])
            self.assertEqual(audit["events"][-1]["detail"]["actual_amount"], 1)
            self.assertEqual(audit["events"][-1]["detail"]["evidence_hash"],
                             audit["operation"]["evidence_hash"])
            self.assertEqual(invoke("audit", "job"), audit)
            economy = invoke("economy")
            self.assertEqual(economy["unit"], "local_credit")
            self.assertEqual(economy["book"]["spent"], 1)
            self.assertEqual(economy["costs"], [{"operation_id": "job", "amount": 1,
                              "evidence_hash": audit["operation"]["evidence_hash"]}])
            self.assertEqual(invoke("economy"), economy)
            with sqlite3.connect(db) as conn:
                conn.execute("UPDATE events SET detail='{}' WHERE kind='CONFIRMED'")
            conn.close()
            invoke("economy", success=False)
            with sqlite3.connect(db) as conn:
                conn.execute("UPDATE events SET detail=? WHERE kind='CONFIRMED'",
                             (json.dumps(audit["events"][-1]["detail"]),))
            conn.close()

            import time
            sys.path.insert(0, str(ROOT / "implementation/runtime"))
            from oaen_runtime.receipts import ReceiptContext, generate_key, open_receipt, ReceiptError
            key = generate_key()
            keyfile = Path(folder) / "receipt.key"
            keyfile.write_bytes(key)
            now = int(time.time())
            envelope = invoke("receipt", "job", "--key-file", keyfile,
                              "--expires-at", str(now + 60))
            context = ReceiptContext("oaen.local-operation-audit.v1",
                                     envelope["header"]["root_id"],
                                     audit["operation"]["operation_key"], "local-audit")
            self.assertEqual(open_receipt(envelope, key, context, now=now), audit)
            self.assertNotIn("actual_amount", json.dumps(envelope))
            stored = invoke("receipt", "job", "--key-file", keyfile,
                            "--expires-at", str(now + 60), "--store")
            self.assertEqual(invoke("receipt", "job", "--key-file", keyfile,
                                    "--expires-at", str(now + 60), "--store"), stored)
            self.assertEqual(open_receipt(stored, key, context, now=now), audit)
            invoke("receipt", "job", "--key-file", keyfile,
                   "--expires-at", str(now + 61), "--store", success=False)
            wrong = Path(folder) / "wrong.key"
            wrong.write_bytes(generate_key())
            invoke("receipt", "job", "--key-file", wrong,
                   "--expires-at", str(now + 60), "--store", success=False)
            with sqlite3.connect(db) as conn:
                self.assertEqual(conn.execute("SELECT count(*) FROM local_receipts").fetchone()[0], 1)
            conn.close()

            with self.assertRaises(ReceiptError):
                open_receipt(envelope, generate_key(), context, now=now)
            with self.assertRaises(ReceiptError):
                open_receipt(envelope, key, context, now=now + 60)
            invoke("receipt", "job", "--key-file", keyfile,
                   "--expires-at", str(now - 1), success=False)

            with sqlite3.connect(db) as conn:
                conn.execute("UPDATE catalog_results SET report='{}'")
            conn.close()
            self.assertIn("CONFLICTING_TERMINAL_EVIDENCE", invoke("result", "job", success=False))

    def test_reconcile_after_durable_result_before_settlement(self):
        # Simulate process loss after the worker commits but before resolve.
        sys.path.insert(0, str(ROOT / "tools"))
        import oaen
        from oaen_runtime.executor import DispatchRequest
        from oaen_runtime.kernel import encode_request
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "agent.sqlite"
            kernel = oaen.Kernel.bootstrap(db, balance=1, reserve=0,
                                           per_action=1, per_day=1,
                                           providers=[oaen.PROVIDER])
            generation = kernel.acquire_generation(expected=0)
            payload = {name: {sku: item.record() for sku, item in
                       oaen.read_catalog(SAMPLE / (name + ".csv"), oaen.COLUMNS).items()}
                       for name in ("approved", "candidate")}
            kernel.prepare("recover", oaen.PROVIDER, payload, 1, generation)
            action = kernel.dispatch("recover", generation)
            request = DispatchRequest(operation_id="recover", provider=oaen.PROVIDER,
                                      operation_key=action["operation_key"],
                                      request_hash=action["request_hash"], generation=generation,
                                      body=encode_request(oaen.PROVIDER, payload, 1))
            oaen.LocalCatalog(db).submit(request)
            self.assertEqual(kernel.get("recover")["state"], "SUBMITTED")
            for _ in range(2):
                result = subprocess.run([sys.executable, ROOT / "tools/oaen.py", "--db", db,
                                         "result", "recover"], text=True, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["state"], "CONFIRMED")
            self.assertEqual(kernel.snapshot()["spent"], 1)
            with sqlite3.connect(db) as conn:
                self.assertEqual(conn.execute("SELECT count(*) FROM catalog_results").fetchone()[0], 1)
            conn.close()

    def test_worker_rejects_unbound_and_undispatched_requests(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import oaen
        from dataclasses import replace
        from oaen_runtime.executor import DispatchRequest
        from oaen_runtime.kernel import encode_request
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "agent.sqlite"
            kernel = oaen.Kernel.bootstrap(db, balance=1, reserve=0,
                                           per_action=1, per_day=1,
                                           providers=[oaen.PROVIDER])
            generation = kernel.acquire_generation(expected=0)
            payload = {name: {sku: item.record() for sku, item in
                       oaen.read_catalog(SAMPLE / (name + ".csv"), oaen.COLUMNS).items()}
                       for name in ("approved", "candidate")}
            action = kernel.prepare("job", oaen.PROVIDER, payload, 1, generation)
            request = DispatchRequest(operation_id="job", provider=oaen.PROVIDER,
                                      operation_key=action["operation_key"],
                                      request_hash=action["request_hash"], generation=generation,
                                      body=encode_request(oaen.PROVIDER, payload, 1))
            adapter = oaen.LocalCatalog(db)
            with self.assertRaisesRegex(oaen.Rejected, "UNAUTHORIZED_CATALOG_DISPATCH"):
                adapter.submit(request)
            kernel.dispatch("job", generation)
            for forged in (replace(request, operation_id="missing"),
                           replace(request, operation_key="forged"),
                           replace(request, body=encode_request(oaen.PROVIDER, payload, 2))):
                with self.assertRaisesRegex(oaen.Rejected, "UNAUTHORIZED_CATALOG_DISPATCH"):
                    adapter.submit(forged)
            self.assertIsNone(adapter.lookup(request))
            self.assertEqual(kernel.snapshot()["reserved"], 1)
            self.assertEqual(adapter.submit(request).outcome, "CONFIRMED")

    def test_concurrent_distinct_jobs_cannot_overspend(self):
        from concurrent.futures import ThreadPoolExecutor
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "agent.sqlite"
            def invoke(*args):
                return subprocess.run([sys.executable, ROOT / "tools/oaen.py",
                                       "--db", db, *args], text=True, capture_output=True)
            self.assertEqual(invoke("init", "--credits", "1").returncode, 0)
            inputs = [SAMPLE / "approved.csv", SAMPLE / "candidate.csv"]
            with ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(lambda i: invoke("run", f"job-{i}", *inputs), range(4)))
            self.assertEqual(sum(r.returncode == 0 for r in results), 1)
            self.assertEqual(json.loads(invoke("status").stdout)["spent"], 1)
            with sqlite3.connect(db) as conn:
                self.assertEqual(conn.execute("SELECT count(*) FROM catalog_results").fetchone()[0], 1)
            conn.close()

    def test_reconcile_fenced_absence_releases_reserved_credit(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import oaen
        from oaen_runtime.executor import DispatchRequest
        from oaen_runtime.kernel import encode_request
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "agent.sqlite"
            kernel = oaen.Kernel.bootstrap(db, balance=1, reserve=0,
                                           per_action=1, per_day=1,
                                           providers=[oaen.PROVIDER])
            generation = kernel.acquire_generation(expected=0)
            payload = {name: {sku: item.record() for sku, item in
                       oaen.read_catalog(SAMPLE / (name + ".csv"), oaen.COLUMNS).items()}
                       for name in ("approved", "candidate")}
            kernel.prepare("lost", oaen.PROVIDER, payload, 1, generation)
            action = kernel.dispatch("lost", generation)
            request = DispatchRequest(operation_id="lost", provider=oaen.PROVIDER,
                                      operation_key=action["operation_key"],
                                      request_hash=action["request_hash"], generation=generation,
                                      body=encode_request(oaen.PROVIDER, payload, 1))
            adapter = oaen.LocalCatalog(db)
            self.assertIsNone(adapter.lookup(request))
            result = oaen.Executor(kernel, {oaen.PROVIDER: adapter}).reconcile("lost", generation)
            self.assertEqual(result["state"], "NOT_EXECUTED")
            self.assertEqual(kernel.snapshot()["reserved"], 0)
            self.assertEqual(kernel.snapshot()["spent"], 0)
            self.assertEqual(kernel.snapshot()["available"], 1)
            with self.assertRaisesRegex(oaen.Rejected, "UNAUTHORIZED_CATALOG_DISPATCH"):
                adapter.submit(request)
