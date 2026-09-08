"""Provider boundary integration tests; no external network or real funds."""
import hashlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "implementation/runtime"))
from oaen_runtime.kernel import Kernel, Rejected, RemoteEvidence
from oaen_runtime.executor import Executor, UncertainExecution


class Adapter:
    def __init__(self, kernel):
        self.kernel = kernel
        self.calls = []
        self.result = "confirm"
        self.lookups = []

    def submit(self, request):
        self.calls.append(request)
        assert self.kernel.get(request.operation_id)["state"] == "SUBMITTED"
        assert hashlib.sha256(request.body).hexdigest() == request.request_hash
        if self.result == "timeout":
            raise TimeoutError("private provider diagnostic")
        if self.result == "malformed":
            return {"status": "success"}
        return self.lookup(request)

    def lookup(self, request):
        self.lookups.append(request)
        if self.result == "pending":
            return None
        return RemoteEvidence(request.provider, request.operation_key,
                              request.request_hash, "CONFIRMED", 30, "receipt-1")


class ExecutorTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.kernel = Kernel.bootstrap(Path(directory.name) / "ledger", balance=1000,
                                       reserve=100, per_action=100, per_day=200,
                                       providers=["a"], clock=lambda: 100)
        self.generation = self.kernel.acquire_generation(0)
        self.payload = {"task": "hello"}
        self.kernel.prepare("op", "a", self.payload, 50, self.generation)
        self.adapter = Adapter(self.kernel)
        self.executor = Executor(self.kernel, {"a": self.adapter})

    def test_commits_before_submission_and_settles(self):
        result = self.executor.execute("op", self.payload, self.generation)
        self.assertEqual(result["state"], "CONFIRMED")
        self.assertEqual(self.kernel.snapshot()["spent"], 30)
        request = self.adapter.calls[0]
        self.assertEqual(json.loads(request.body)["payload"], self.payload)
        self.assertEqual(request.generation, self.generation)

    def test_wrong_payload_never_reaches_adapter(self):
        with self.assertRaises(Rejected):
            self.executor.execute("op", {"task": "changed"}, self.generation)
        self.assertEqual(self.adapter.calls, [])
        self.assertEqual(self.kernel.get("op")["state"], "PREPARED")

    def test_missing_adapter_never_dispatches(self):
        with self.assertRaises(Rejected):
            Executor(self.kernel, {}).execute("op", self.payload, self.generation)
        self.assertEqual(self.kernel.get("op")["state"], "PREPARED")

    def test_timeout_and_malformed_response_hold_liability(self):
        for outcome in ("timeout", "malformed"):
            with self.subTest(outcome=outcome):
                self.adapter.result = outcome
                operation_id = outcome
                self.kernel.prepare(operation_id, "a", {}, 50, self.generation)
                with self.assertRaises(UncertainExecution) as caught:
                    self.executor.execute(operation_id, {}, self.generation)
                self.assertNotIn("private", str(caught.exception))
                self.assertEqual(self.kernel.get(operation_id)["state"], "UNKNOWN")
        self.assertEqual(self.kernel.snapshot()["reserved"], 150)

    def test_pending_lookup_does_not_release_or_resubmit(self):
        self.adapter.result = "pending"
        with self.assertRaises(UncertainExecution):
            self.executor.execute("op", self.payload, self.generation)
        before = self.kernel.snapshot()
        self.executor.reconcile("op", self.generation)
        self.assertEqual(len(self.adapter.calls), 1)
        self.assertEqual(self.kernel.snapshot(), before)

    def test_recovery_queries_without_original_private_payload_or_resend(self):
        self.adapter.result = "timeout"
        with self.assertRaises(UncertainExecution):
            self.executor.execute("op", self.payload, self.generation)
        self.generation = self.kernel.acquire_generation(self.generation)
        self.adapter.result = "confirm"
        result = Executor(self.kernel, {"a": self.adapter}).reconcile("op", self.generation)
        self.assertEqual(result["state"], "CONFIRMED")
        self.assertEqual(len(self.adapter.calls), 1)

    def test_repeat_execute_never_resubmits(self):
        self.executor.execute("op", self.payload, self.generation)
        with self.assertRaises(Rejected):
            self.executor.execute("op", self.payload, self.generation)
        self.assertEqual(len(self.adapter.calls), 1)

    def test_stale_generation_never_submits(self):
        self.kernel.acquire_generation(self.generation)
        with self.assertRaises(Rejected):
            self.executor.execute("op", self.payload, self.generation)
        self.assertEqual(self.adapter.calls, [])

    def test_adapter_registry_is_copied(self):
        registry = {"a": self.adapter}
        executor = Executor(self.kernel, registry)
        registry.clear()
        executor.execute("op", self.payload, self.generation)
        self.assertEqual(len(self.adapter.calls), 1)

    def test_payload_mutation_after_validation_cannot_change_sent_bytes(self):
        dispatch = self.kernel.dispatch
        def mutate(*args):
            self.payload["task"] = "changed-after-validation"
            return dispatch(*args)
        with patch.object(self.kernel, "dispatch", side_effect=mutate):
            self.executor.execute("op", self.payload, self.generation)
        self.assertEqual(json.loads(self.adapter.calls[0].body)["payload"], {"task": "hello"})

    def test_takeover_during_remote_call_holds_funds_until_new_owner_reconciles(self):
        submit = self.adapter.submit
        def takeover(request):
            self.kernel.acquire_generation(self.generation)
            return submit(request)
        with patch.object(self.adapter, "submit", side_effect=takeover):
            with self.assertRaises(UncertainExecution):
                self.executor.execute("op", self.payload, self.generation)
        self.assertEqual(self.kernel.get("op")["state"], "SUBMITTED")
        self.assertEqual(self.kernel.snapshot()["reserved"], 50)
        self.executor.reconcile("op", self.generation+1)
        self.assertEqual(self.kernel.snapshot()["spent"], 30)

    def test_stale_reconciliation_never_calls_adapter(self):
        self.kernel.dispatch("op", self.generation)
        self.kernel.acquire_generation(self.generation)
        with self.assertRaises(Rejected):
            self.executor.reconcile("op", self.generation)
        self.assertEqual(self.adapter.lookups, [])

    def test_interruption_retains_submitted_record_for_recovery(self):
        with patch.object(self.adapter, "submit", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.executor.execute("op", self.payload, self.generation)
        self.assertEqual(self.kernel.get("op")["state"], "SUBMITTED")
        self.assertEqual(self.kernel.snapshot()["reserved"], 50)
        self.executor.reconcile("op", self.generation)
        self.assertEqual(self.kernel.get("op")["state"], "CONFIRMED")

    def test_concurrent_execute_submits_only_once(self):
        def execute():
            try:
                return self.executor.execute("op", self.payload, self.generation)["state"]
            except Rejected:
                return "REJECTED"
        with ThreadPoolExecutor(max_workers=2) as workers:
            results = list(workers.map(lambda _: execute(), range(2)))
        self.assertCountEqual(results, ["CONFIRMED", "REJECTED"])
        self.assertEqual(len(self.adapter.calls), 1)
        self.assertEqual(self.kernel.snapshot()["spent"], 30)

    def test_invalid_lookup_evidence_preserves_unknown_and_never_submits(self):
        self.kernel.dispatch("op", self.generation)
        a = self.kernel.get("op")
        evidence = RemoteEvidence("a", a["operation_key"], a["request_hash"], "CONFIRMED", 30, "receipt")
        changes = [{"provider": "wrong"}, {"operation_key": "wrong"},
                   {"request_hash": "wrong"}, {"amount": 51},
                   {"outcome": "NOT_EXECUTED", "amount": 1}]
        for change in changes:
            with self.subTest(change=change), patch.object(self.adapter, "lookup", return_value=replace(evidence, **change)):
                with self.assertRaises(UncertainExecution):
                    self.executor.reconcile("op", self.generation)
                self.assertEqual(self.kernel.snapshot()["reserved"], 50)
                self.assertEqual(self.kernel.get("op")["state"], "UNKNOWN")
        self.assertEqual(self.adapter.calls, [])

    def test_lookup_exception_preserves_liability(self):
        self.kernel.dispatch("op", self.generation)
        with patch.object(self.adapter, "lookup", side_effect=TimeoutError):
            with self.assertRaises(UncertainExecution):
                self.executor.reconcile("op", self.generation)
        self.assertEqual(self.kernel.snapshot()["reserved"], 50)
        self.assertEqual(self.adapter.calls, [])

    def test_concurrent_terminal_result_is_not_overwritten(self):
        def settle_then_conflict(request):
            accepted = self.adapter.lookup(request)
            self.kernel.resolve("op", self.generation, accepted)
            return replace(accepted, amount=40)
        with patch.object(self.adapter, "submit", side_effect=settle_then_conflict):
            with self.assertRaises(UncertainExecution):
                self.executor.execute("op", self.payload, self.generation)
        self.assertEqual(self.kernel.get("op")["state"], "CONFIRMED")
        self.assertEqual(self.kernel.snapshot()["spent"], 30)


if __name__ == "__main__":
    unittest.main()
