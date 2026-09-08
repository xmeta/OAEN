"""Executable safety contract against real durable SQLite state."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "implementation" / "runtime"))
from oaen_runtime.kernel import Kernel, Rejected, RemoteEvidence


class KernelTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "kernel.sqlite"
        self.now = 10 * 86400 + 100
        self.kernel = Kernel.bootstrap(self.path, balance=1000, reserve=100,
                                       per_action=500, per_day=800,
                                       providers=["provider"], clock=lambda: self.now)
        self.generation = self.kernel.acquire_generation(0)

    def prepare(self, operation_id="op", amount=100, **kwargs):
        return self.kernel.prepare(operation_id, kwargs.pop("provider", "provider"),
                                   kwargs.pop("payload", {"task": "hello"}), amount,
                                   kwargs.pop("generation", self.generation), **kwargs)

    def evidence(self, operation_id="op", outcome="CONFIRMED", amount=70, **changes):
        operation = self.kernel.get(operation_id)
        fields = dict(provider=operation["provider"], operation_key=operation["operation_key"],
                      request_hash=operation["request_hash"], outcome=outcome,
                      amount=amount, reference="receipt-1")
        fields.update(changes)
        return RemoteEvidence(**fields)

    def assertConserved(self):
        state = self.kernel.snapshot()
        self.assertEqual(sum(state[key] for key in ("available", "reserved", "spent", "protected")), state["total"])
        self.assertTrue(all(state[key] >= 0 for key in ("available", "reserved", "spent", "protected")))
        return state

    def test_bootstrap_persists_real_database_and_conservation(self):
        state = self.assertConserved()
        self.assertEqual((state["available"], state["protected"], state["total"]), (900, 100, 1000))
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        self.assertEqual(Kernel(self.path, clock=lambda: self.now).snapshot(), state)

    def test_non_json_keys_and_values_cannot_alias_operation_identity(self):
        for index, payload in enumerate(({1: "x"}, {"nested": {False: "x"}}, {"tuple": (1, 2)})):
            with self.subTest(payload=payload), self.assertRaises(Rejected):
                self.prepare(operation_id=f"invalid-json-{index}", payload=payload)

    def test_runtime_uses_rollback_journal(self):
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(connection.execute("PRAGMA journal_mode").fetchone()[0], "delete")

    def test_bootstrap_rejects_invalid_atomic_units_and_bounds(self):
        defaults = dict(balance=1000, reserve=100, per_action=500, per_day=800, providers=["provider"])
        cases = [dict(balance=True), dict(balance=float("nan")), dict(balance=-1),
                 dict(balance=2**63), dict(reserve=-1), dict(reserve=1001),
                 dict(per_action=0), dict(per_action=801), dict(per_day=True)]
        for index, change in enumerate(cases):
            with self.subTest(change=change), self.assertRaises((Rejected, ValueError, TypeError)):
                Kernel.bootstrap(Path(self.directory.name) / f"invalid-{index}.sqlite", **(defaults | change))

    def test_generation_compare_and_swap_rejects_stale_owner(self):
        self.assertEqual(self.generation, 1)
        other = Kernel(self.path, clock=lambda: self.now)
        self.assertEqual(other.acquire_generation(1), 2)
        with self.assertRaises(Rejected):
            self.kernel.acquire_generation(1)
        with self.assertRaises(Rejected):
            self.prepare()

    def test_none_generation_never_bypasses_fencing(self):
        self.prepare("prepared")
        self.prepare("submitted")
        self.kernel.dispatch("submitted", self.generation)
        calls = [
            lambda: self.prepare("new", generation=None),
            lambda: self.kernel.dispatch("prepared", None),
            lambda: self.kernel.cancel("prepared", None),
            lambda: self.kernel.unknown("submitted", None),
            lambda: self.kernel.resolve("submitted", None, self.evidence("submitted")),
            lambda: self.kernel.restrict(None, per_action=0, per_day=0, pause=True),
        ]
        for call in calls:
            with self.subTest(call=call), self.assertRaises(Rejected):
                call()

    def test_prepare_is_idempotent_without_second_reservation(self):
        first = self.prepare(payload={"b": 2, "a": 1})
        state = self.kernel.snapshot()
        again = self.prepare(payload={"a": 1, "b": 2})
        self.assertEqual(first["operation_key"], again["operation_key"])
        self.assertEqual(first["request_hash"], again["request_hash"])
        self.assertEqual(state, self.kernel.snapshot())

    def test_operation_identity_cannot_change(self):
        self.prepare()
        before = self.kernel.snapshot()
        for change in ({"amount": 101}, {"payload": {"task": "other"}}, {"provider": "other"}):
            with self.subTest(change=change), self.assertRaises(Rejected):
                self.prepare(**change)
        self.assertEqual(before, self.kernel.snapshot())

    def test_prepare_rejects_invalid_money_payload_and_provider(self):
        before = self.kernel.snapshot()
        for amount in (True, -1, float("nan"), 1.5, 2**63):
            with self.subTest(amount=amount), self.assertRaises((Rejected, ValueError, TypeError)):
                self.prepare(amount=amount)
        with self.assertRaises((Rejected, ValueError, TypeError)):
            self.prepare(payload={"invalid": float("nan")})
        with self.assertRaises(Rejected):
            self.prepare(provider="unlisted")
        self.assertEqual(before, self.kernel.snapshot())

    def test_rejected_action_limit_rolls_back_all_money(self):
        before = self.kernel.snapshot()
        with self.assertRaises(Rejected):
            self.prepare(amount=501)
        self.assertEqual(before, self.kernel.snapshot())

    def race_reservations(self, amount, count=8):
        barrier = threading.Barrier(count)
        def reserve(index):
            session = Kernel(self.path, clock=lambda: self.now)
            barrier.wait(timeout=15)
            try:
                session.prepare(f"race-{index}", "provider", {"i": index}, amount, self.generation)
                return True
            except Rejected:
                return False
        with ThreadPoolExecutor(max_workers=count) as pool:
            return sum(pool.map(reserve, range(count)))

    def test_concurrent_sessions_cannot_overreserve_daily_limit(self):
        self.assertEqual(self.race_reservations(200), 4)
        self.assertEqual(self.assertConserved()["reserved"], 800)

    def test_concurrent_sessions_cannot_spend_protected_balance(self):
        self.path = Path(self.directory.name) / "small.sqlite"
        self.kernel = Kernel.bootstrap(self.path, balance=550, reserve=100, per_action=200,
                                       per_day=1000, providers=["provider"], clock=lambda: self.now)
        self.generation = self.kernel.acquire_generation(0)
        self.assertEqual(self.race_reservations(200), 2)
        state = self.assertConserved()
        self.assertEqual((state["available"], state["reserved"], state["protected"]), (50, 400, 100))

    def test_dispatch_is_at_most_once(self):
        self.prepare()
        self.assertEqual(self.kernel.dispatch("op", self.generation)["state"], "SUBMITTED")
        before = self.kernel.snapshot()
        with self.assertRaises(Rejected):
            self.kernel.dispatch("op", self.generation)
        self.assertEqual(before, self.kernel.snapshot())

    def test_process_death_after_dispatch_never_permits_redispatch(self):
        self.prepare()
        script = "import os,sys; sys.path.insert(0,sys.argv[1]); from oaen_runtime.kernel import Kernel; k=Kernel(sys.argv[2],clock=lambda:int(sys.argv[3])); k.dispatch('op',int(sys.argv[4])); os._exit(23)"
        result = subprocess.run([sys.executable, "-c", script, str(ROOT / "implementation" / "runtime"),
                                 str(self.path), str(self.now), str(self.generation)], capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 23, result.stderr.decode())
        reopened = Kernel(self.path, clock=lambda: self.now)
        generation = reopened.acquire_generation(self.generation)
        self.assertEqual(reopened.get("op")["state"], "SUBMITTED")
        with self.assertRaises(Rejected):
            reopened.dispatch("op", generation)
        self.assertEqual(reopened.snapshot()["reserved"], 100)

    def test_stale_generation_cannot_dispatch_cancel_or_resolve(self):
        self.prepare()
        self.kernel.acquire_generation(self.generation)
        for action in (lambda: self.kernel.dispatch("op", self.generation),
                       lambda: self.kernel.cancel("op", self.generation),
                       lambda: self.kernel.resolve("op", self.generation, self.evidence())):
            with self.assertRaises(Rejected):
                action()
        self.assertEqual(self.kernel.get("op")["state"], "PREPARED")

    def test_prepared_operation_cannot_dispatch_on_later_day(self):
        self.prepare()
        self.now += 86400
        with self.assertRaises(Rejected):
            self.kernel.dispatch("op", self.generation)
        self.assertEqual(self.kernel.snapshot()["reserved"], 100)
        self.kernel.cancel("op", self.generation)
        self.prepare("new-id")
        self.assertEqual(self.kernel.dispatch("new-id", self.generation)["state"], "SUBMITTED")

    def test_clock_rollback_rejected_without_releasing_reservation(self):
        self.prepare()
        before = self.kernel.snapshot()
        self.now -= 1
        with self.assertRaises(Rejected):
            self.kernel.dispatch("op", self.generation)
        self.now += 1
        self.assertEqual(before, self.kernel.snapshot())

    def test_unknown_keeps_funds_reserved_across_restart_and_day(self):
        self.prepare()
        self.kernel.dispatch("op", self.generation)
        self.assertEqual(self.kernel.unknown("op", self.generation)["state"], "UNKNOWN")
        self.now += 86400
        self.kernel = Kernel(self.path, clock=lambda: self.now)
        self.assertEqual(self.assertConserved()["reserved"], 100)
        with self.assertRaises(Rejected):
            self.kernel.cancel("op", self.generation)
        with self.assertRaises(Rejected):
            self.kernel.dispatch("op", self.generation)

    def test_confirmation_settles_actual_cost_and_releases_difference(self):
        self.prepare()
        self.kernel.dispatch("op", self.generation)
        self.kernel.unknown("op", self.generation)
        self.assertEqual(self.kernel.resolve("op", self.generation, self.evidence())["state"], "CONFIRMED")
        state = self.assertConserved()
        self.assertEqual((state["available"], state["reserved"], state["spent"]), (830, 0, 70))

    def test_not_executed_requires_zero_amount_and_releases_funds(self):
        self.prepare()
        self.kernel.dispatch("op", self.generation)
        with self.assertRaises(Rejected):
            self.kernel.resolve("op", self.generation, self.evidence(outcome="NOT_EXECUTED", amount=1))
        self.kernel.resolve("op", self.generation, self.evidence(outcome="NOT_EXECUTED", amount=0))
        state = self.assertConserved()
        self.assertEqual((state["available"], state["reserved"], state["spent"]), (900, 0, 0))

    def test_evidence_requires_all_bindings_and_bounded_cost(self):
        self.prepare()
        self.kernel.dispatch("op", self.generation)
        before = self.kernel.snapshot()
        for change in ({"provider": "other"}, {"operation_key": "other"}, {"request_hash": "other"},
                       {"outcome": "NOT_FOUND"}, {"amount": 101}, {"amount": -1}, {"amount": True}):
            with self.subTest(change=change), self.assertRaises((Rejected, ValueError, TypeError)):
                self.kernel.resolve("op", self.generation, self.evidence(**change))
        self.assertEqual(before, self.kernel.snapshot())

    def test_terminal_evidence_is_idempotent_and_conflicts_are_rejected(self):
        self.prepare()
        self.kernel.dispatch("op", self.generation)
        evidence = self.evidence()
        self.kernel.resolve("op", self.generation, evidence)
        before = self.kernel.snapshot()
        self.kernel.resolve("op", self.generation, evidence)
        self.assertEqual(before, self.kernel.snapshot())
        for evidence in (self.evidence(amount=71), self.evidence(outcome="NOT_EXECUTED", amount=0),
                         self.evidence(reference="contradictory-receipt")):
            with self.assertRaises(Rejected):
                self.kernel.resolve("op", self.generation, evidence)
        self.assertEqual(before, self.kernel.snapshot())

    def test_only_prepared_operations_can_cancel(self):
        self.prepare()
        self.assertEqual(self.kernel.cancel("op", self.generation)["state"], "CANCELLED")
        self.assertEqual(self.assertConserved()["available"], 900)
        with self.assertRaises(Rejected):
            self.kernel.dispatch("op", self.generation)
        self.prepare("submitted")
        self.kernel.dispatch("submitted", self.generation)
        with self.assertRaises(Rejected):
            self.kernel.cancel("submitted", self.generation)

    def test_policy_only_tightens_and_pause_blocks_dispatch(self):
        self.prepare()
        original_version = self.kernel.snapshot()["policy_version"]
        self.kernel.restrict(self.generation, per_action=200, per_day=400)
        self.assertGreater(self.kernel.snapshot()["policy_version"], original_version)
        with self.assertRaises(Rejected):
            self.kernel.restrict(self.generation, per_action=300, per_day=400)
        with self.assertRaises(Rejected):
            self.prepare("oversized", amount=201)
        self.kernel.restrict(self.generation, per_action=200, per_day=400, pause=True)
        with self.assertRaises(Rejected):
            self.kernel.dispatch("op", self.generation)
        with self.assertRaises(Rejected):
            self.prepare("paused")
        try:
            self.kernel.restrict(self.generation, per_action=200, per_day=400, pause=False)
        except Rejected:
            pass
        self.assertTrue(self.kernel.snapshot()["paused"])

    def test_pause_allows_reconciliation_of_already_submitted_operation(self):
        self.prepare()
        self.kernel.dispatch("op", self.generation)
        self.kernel.restrict(self.generation, per_action=200, per_day=400, pause=True)
        self.kernel.unknown("op", self.generation)
        self.kernel.resolve("op", self.generation, self.evidence())
        self.assertEqual(self.assertConserved()["spent"], 70)

    def test_policy_restriction_rechecks_prepared_operations_at_dispatch(self):
        self.prepare(amount=300)
        self.kernel.restrict(self.generation, per_action=200, per_day=400)
        before = self.kernel.snapshot()
        with self.assertRaises(Rejected):
            self.kernel.dispatch("op", self.generation)
        self.assertEqual(self.kernel.get("op")["state"], "PREPARED")
        self.assertEqual(before, self.kernel.snapshot())
        self.kernel.cancel("op", self.generation)
        self.assertEqual(self.assertConserved()["available"], 900)

    def test_settled_spend_still_counts_toward_daily_cap_across_sessions(self):
        self.prepare("first", amount=500)
        self.kernel.dispatch("first", self.generation)
        self.kernel.resolve("first", self.generation, self.evidence("first", amount=500))
        other = Kernel(self.path, clock=lambda: self.now)
        before = self.kernel.snapshot()
        with self.assertRaises(Rejected):
            other.prepare("second", "provider", {}, 301, self.generation)
        self.assertEqual(before, self.kernel.snapshot())
        self.now += 86400
        self.prepare("next-day", amount=301)
        self.assertConserved()

    def test_events_are_durable_ordered_and_do_not_store_raw_payload(self):
        secret = "sensitive-payload-marker-771830"
        self.prepare(payload={"secret": secret})
        self.kernel.dispatch("op", self.generation)
        first = self.kernel.events()
        self.assertGreaterEqual(len(first), 3)
        self.kernel.unknown("op", self.generation)
        all_events = self.kernel.events()
        self.assertEqual(all_events[:len(first)], first)
        self.assertGreater(len(all_events), len(first))
        self.assertEqual(Kernel(self.path, clock=lambda: self.now).events(), all_events)
        self.assertNotIn(secret, json.dumps(all_events))
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertNotIn(secret, "\n".join(connection.iterdump()))


if __name__ == "__main__":
    unittest.main()
