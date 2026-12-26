"""Transactional authority, exposure reservations, and durable effect journal.

This is a trusted service library, not an authentication or consensus service.
The Planner cannot access its database, control methods, or settlement methods.
Only an authenticated, qualified adapter may supply RemoteEvidence. A reference
or a hash is a binding identifier, not proof of finality or non-execution.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass
import hashlib
import json
import math
from pathlib import Path
import sqlite3
import time
import uuid


MAX_INT = (1 << 63) - 1
TERMINAL = {"CONFIRMED", "NOT_EXECUTED", "CANCELLED"}
_CONTROL_TRANSACTION = object()


class Rejected(ValueError):
    """The requested state transition was not authorized; nothing was changed."""


@dataclass(frozen=True)
class RemoteEvidence:
    provider: str
    operation_key: str
    request_hash: str
    outcome: str
    amount: int
    reference: str


def _integer(value, name, minimum=0):
    if type(value) is not int or not minimum <= value <= MAX_INT:
        raise Rejected(f"INVALID_{name}")
    return value


def _text(value, name):
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise Rejected(f"INVALID_{name}")
    return value


def _json_value(data, depth=0):
    if depth > 64:
        raise Rejected("JSON_TOO_DEEP")
    if type(data) is dict:
        for key, value in data.items():
            if type(key) is not str:
                raise Rejected("INVALID_JSON_KEY")
            _json_value(value, depth+1)
    elif type(data) is list:
        for value in data:
            _json_value(value, depth+1)
    elif data is not None and type(data) not in (str, int, float, bool):
        raise Rejected("INVALID_JSON_VALUE")


def _canonical_bytes(data):
    _json_value(data)
    try:
        encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise Rejected("INVALID_JSON") from exc
    return encoded.encode("utf-8")


def _digest(data):
    return hashlib.sha256(_canonical_bytes(data)).hexdigest()


def encode_request(provider, payload, amount):
    """Immutable request bytes shared by reservation and trusted adapters."""
    _text(provider, "PROVIDER")
    _integer(amount, "AMOUNT", 1)
    if type(payload) is not dict:
        raise Rejected("INVALID_PAYLOAD")
    return _canonical_bytes({"provider": provider, "amount": amount, "payload": payload})


class Kernel:
    def __init__(self, path, *, clock=time.time):
        self.path = Path(path).resolve()
        self.clock = clock
        with self._connect() as db:
            if db.execute("PRAGMA user_version").fetchone()[0] != 1:
                raise Rejected("UNSUPPORTED_SCHEMA")
            if db.execute("SELECT count(*) FROM policy").fetchone()[0] != 1:
                raise Rejected("UNINITIALIZED_KERNEL")

    @classmethod
    def bootstrap(cls, path, *, balance, reserve, per_action, per_day, providers, clock=time.time):
        for name, value in (("BALANCE", balance), ("RESERVE", reserve)):
            _integer(value, name)
        _integer(per_action, "PER_ACTION", 1)
        _integer(per_day, "PER_DAY", 1)
        if reserve > balance or per_action > per_day:
            raise Rejected("INVALID_POLICY")
        if not isinstance(providers, (list, tuple)) or not providers:
            raise Rejected("INVALID_PROVIDERS")
        for provider in providers:
            _text(provider, "PROVIDER")
        target = Path(path).resolve()
        target.touch(exist_ok=False)
        db = sqlite3.connect(target)
        try:
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("PRAGMA synchronous=EXTRA")
            db.executescript("""
                CREATE TABLE policy (
                    id INTEGER PRIMARY KEY CHECK(id=1), root TEXT NOT NULL,
                    generation INTEGER NOT NULL, policy_version INTEGER NOT NULL,
                    per_action INTEGER NOT NULL, per_day INTEGER NOT NULL,
                    providers TEXT NOT NULL, paused INTEGER NOT NULL,
                    last_time INTEGER NOT NULL
                );
                CREATE TABLE book (
                    id INTEGER PRIMARY KEY CHECK(id=1), total INTEGER NOT NULL,
                    available INTEGER NOT NULL CHECK(available>=0),
                    reserved INTEGER NOT NULL CHECK(reserved>=0),
                    spent INTEGER NOT NULL CHECK(spent>=0),
                    protected INTEGER NOT NULL CHECK(protected>=0),
                    CHECK(available+reserved+spent+protected=total)
                );
                CREATE TABLE effects (
                    operation_id TEXT PRIMARY KEY, operation_key TEXT UNIQUE NOT NULL,
                    request_hash TEXT NOT NULL, provider TEXT NOT NULL,
                    amount INTEGER NOT NULL, day INTEGER NOT NULL,
                    generation INTEGER NOT NULL, policy_version INTEGER NOT NULL,
                    state TEXT NOT NULL, evidence_hash TEXT
                );
                CREATE TABLE daily (day INTEGER PRIMARY KEY, exposure INTEGER NOT NULL CHECK(exposure>=0));
                CREATE TABLE events (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL, operation_id TEXT,
                    generation INTEGER NOT NULL, timestamp INTEGER NOT NULL,
                    detail TEXT NOT NULL
                );
                PRAGMA user_version=1;
            """)
            with db:
                db.execute("INSERT INTO policy VALUES(1,?,0,1,?,?,?,0,0)",
                           (uuid.uuid4().hex, per_action, per_day, json.dumps(sorted(set(providers)))))
                db.execute("INSERT INTO book VALUES(1,?,?,0,0,?)", (balance, balance-reserve, reserve))
        finally:
            db.close()
        return cls(target, clock=clock)

    @contextmanager
    def _connect(self):
        # mode=rw prevents a typo or lost database from silently creating a new ledger.
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            # Refuse unexpected modes; older SQLite WAL versions have a reset race.
            if db.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                raise Rejected("UNSUPPORTED_JOURNAL_MODE")
            db.execute("PRAGMA synchronous=EXTRA")
            yield db
        finally:
            db.close()

    @contextmanager
    def _transaction(self, generation=_CONTROL_TRANSACTION):
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                policy = dict(db.execute("SELECT * FROM policy WHERE id=1").fetchone())
                if generation is not _CONTROL_TRANSACTION:
                    _integer(generation, "GENERATION", 1)
                    if generation != policy["generation"]:
                        raise Rejected("STALE_GENERATION")
                raw_time = self.clock()
                if type(raw_time) not in (int, float) or not 0 <= raw_time <= MAX_INT or not math.isfinite(raw_time):
                    raise Rejected("INVALID_CLOCK")
                now = _integer(int(raw_time), "CLOCK")
                if now < policy["last_time"]:
                    raise Rejected("CLOCK_REGRESSION")
                db.execute("UPDATE policy SET last_time=? WHERE id=1", (now,))
                yield db, policy, now
                db.commit()
            except BaseException:
                db.rollback()
                raise

    @staticmethod
    def _event(db, kind, operation_id, generation, now, detail):
        db.execute("INSERT INTO events(kind,operation_id,generation,timestamp,detail) VALUES(?,?,?,?,?)",
                   (kind, operation_id, generation, now, json.dumps(detail, sort_keys=True)))

    @staticmethod
    def _effect(db, operation_id):
        _text(operation_id, "OPERATION_ID")
        row = db.execute("SELECT * FROM effects WHERE operation_id=?", (operation_id,)).fetchone()
        if row is None:
            raise Rejected("UNKNOWN_OPERATION")
        return dict(row)

    @staticmethod
    def _exposure(db, day):
        row = db.execute("SELECT exposure FROM daily WHERE day=?", (day,)).fetchone()
        return row[0] if row else 0

    def acquire_generation(self, expected):
        _integer(expected, "GENERATION")
        with self._transaction() as (db, policy, now):
            if expected != policy["generation"] or expected == MAX_INT:
                raise Rejected("STALE_GENERATION")
            generation = expected + 1
            db.execute("UPDATE policy SET generation=? WHERE id=1", (generation,))
            self._event(db, "GENERATION", None, generation, now, {})
            return generation

    def prepare(self, operation_id, provider, payload, amount, generation):
        _text(operation_id, "OPERATION_ID")
        request_hash = hashlib.sha256(encode_request(provider, payload, amount)).hexdigest()
        with self._transaction(generation) as (db, policy, now):
            old = db.execute("SELECT * FROM effects WHERE operation_id=?", (operation_id,)).fetchone()
            if old:
                if old["request_hash"] != request_hash:
                    raise Rejected("IDEMPOTENCY_CONFLICT")
                return dict(old)
            if policy["paused"]:
                raise Rejected("PAUSED")
            if provider not in json.loads(policy["providers"]):
                raise Rejected("PROVIDER_NOT_ALLOWED")
            if amount > policy["per_action"]:
                raise Rejected("PER_ACTION_LIMIT")
            day = now // 86400
            exposure = self._exposure(db, day)
            if amount > policy["per_day"] - exposure:
                raise Rejected("DAILY_LIMIT")
            available = db.execute("SELECT available FROM book WHERE id=1").fetchone()[0]
            if amount > available:
                raise Rejected("RESERVE_VIOLATION")
            key = _digest({"root": policy["root"], "operation_id": operation_id})
            db.execute("INSERT INTO effects VALUES(?,?,?,?,?,?,?,?,?,NULL)",
                       (operation_id, key, request_hash, provider, amount, day,
                        generation, policy["policy_version"], "PREPARED"))
            db.execute("UPDATE book SET available=available-?,reserved=reserved+? WHERE id=1", (amount, amount))
            db.execute("INSERT INTO daily VALUES(?,?) ON CONFLICT(day) DO UPDATE SET exposure=excluded.exposure",
                       (day, exposure+amount))
            self._event(db, "PREPARED", operation_id, generation, now, {"request_hash": request_hash, "amount": amount})
            return self._effect(db, operation_id)

    def dispatch(self, operation_id, generation):
        with self._transaction(generation) as (db, policy, now):
            action = self._effect(db, operation_id)
            if action["state"] != "PREPARED":
                raise Rejected("DISPATCH_NOT_ALLOWED")
            if policy["paused"]:
                raise Rejected("PAUSED")
            if action["day"] != now // 86400:
                raise Rejected("PREPARATION_EXPIRED")
            if action["amount"] > policy["per_action"] or self._exposure(db, action["day"]) > policy["per_day"]:
                raise Rejected("POLICY_RESTRICTED")
            db.execute("UPDATE effects SET state='SUBMITTED',generation=?,policy_version=? WHERE operation_id=?",
                       (generation, policy["policy_version"], operation_id))
            self._event(db, "SUBMITTED", operation_id, generation, now, {})
            return self._effect(db, operation_id)

    def unknown(self, operation_id, generation):
        with self._transaction(generation) as (db, policy, now):
            action = self._effect(db, operation_id)
            if action["state"] == "UNKNOWN":
                return action
            if action["state"] != "SUBMITTED":
                raise Rejected("INVALID_TRANSITION")
            db.execute("UPDATE effects SET state='UNKNOWN' WHERE operation_id=?", (operation_id,))
            self._event(db, "UNKNOWN", operation_id, generation, now, {})
            return self._effect(db, operation_id)

    def resolve(self, operation_id, generation, evidence):
        if not isinstance(evidence, RemoteEvidence):
            raise Rejected("INVALID_EVIDENCE")
        _integer(evidence.amount, "ACTUAL_AMOUNT")
        _text(evidence.reference, "EVIDENCE_REFERENCE")
        if evidence.outcome not in {"CONFIRMED", "NOT_EXECUTED"}:
            raise Rejected("NONTERMINAL_EVIDENCE")
        digest = _digest(asdict(evidence))
        with self._transaction(generation) as (db, policy, now):
            action = self._effect(db, operation_id)
            if any(getattr(evidence, field) != action[field] for field in ("provider", "operation_key", "request_hash")):
                raise Rejected("EVIDENCE_BINDING_MISMATCH")
            if action["state"] in TERMINAL:
                if digest != action["evidence_hash"]:
                    raise Rejected("CONFLICTING_TERMINAL_EVIDENCE")
                return action
            if action["state"] not in {"SUBMITTED", "UNKNOWN"}:
                raise Rejected("INVALID_TRANSITION")
            if evidence.amount > action["amount"] or (evidence.outcome == "NOT_EXECUTED" and evidence.amount != 0):
                raise Rejected("INVALID_ACTUAL_AMOUNT")
            released = action["amount"] - evidence.amount
            db.execute("UPDATE book SET available=available+?,reserved=reserved-?,spent=spent+? WHERE id=1",
                       (released, action["amount"], evidence.amount))
            db.execute("UPDATE daily SET exposure=exposure-? WHERE day=?", (released, action["day"]))
            db.execute("UPDATE effects SET state=?,evidence_hash=? WHERE operation_id=?",
                       (evidence.outcome, digest, operation_id))
            self._event(db, evidence.outcome, operation_id, generation, now,
                        {"evidence_hash": digest, "actual_amount": evidence.amount})
            return self._effect(db, operation_id)

    def cancel(self, operation_id, generation):
        with self._transaction(generation) as (db, policy, now):
            action = self._effect(db, operation_id)
            if action["state"] == "CANCELLED":
                return action
            if action["state"] != "PREPARED":
                raise Rejected("CANNOT_RELEASE_POSSIBLE_EFFECT")
            db.execute("UPDATE book SET available=available+?,reserved=reserved-? WHERE id=1", (action["amount"], action["amount"]))
            db.execute("UPDATE daily SET exposure=exposure-? WHERE day=?", (action["amount"], action["day"]))
            db.execute("UPDATE effects SET state='CANCELLED' WHERE operation_id=?", (operation_id,))
            self._event(db, "CANCELLED", operation_id, generation, now, {})
            return self._effect(db, operation_id)

    def restrict(self, generation, *, per_action, per_day, pause=False):
        _integer(per_action, "PER_ACTION")
        _integer(per_day, "PER_DAY")
        if type(pause) is not bool:
            raise Rejected("INVALID_PAUSE")
        with self._transaction(generation) as (db, policy, now):
            if per_action > policy["per_action"] or per_day > policy["per_day"] or per_action > per_day:
                raise Rejected("AUTHORITY_EXPANSION")
            if policy["policy_version"] == MAX_INT:
                raise Rejected("POLICY_VERSION_EXHAUSTED")
            db.execute("UPDATE policy SET per_action=?,per_day=?,paused=?,policy_version=policy_version+1 WHERE id=1",
                       (per_action, per_day, int(bool(policy["paused"]) or pause)))
            self._event(db, "RESTRICTED", None, generation, now,
                        {"per_action": per_action, "per_day": per_day, "paused": bool(policy["paused"]) or pause})

    def snapshot(self):
        with self._connect() as db:
            row = dict(db.execute("SELECT book.*,generation,policy_version,paused FROM book JOIN policy USING(id)").fetchone())
            row.pop("id")
            row["paused"] = bool(row["paused"])
            return row

    def get(self, operation_id):
        with self._connect() as db:
            return self._effect(db, operation_id)

    def events(self):
        with self._connect() as db:
            return [dict(row) for row in db.execute("SELECT * FROM events ORDER BY sequence")]

    def operation_audit(self, operation_id):
        """Read operation and its events from one SQLite snapshot."""
        with self._connect() as db:
            db.execute("BEGIN")
            action = self._effect(db, operation_id)
            events = [dict(row) for row in db.execute(
                "SELECT * FROM events WHERE operation_id=? ORDER BY sequence",
                (operation_id,))]
            root, = db.execute("SELECT root FROM policy WHERE id=1").fetchone()
            return root, action, events

    def economic_snapshot(self):
        """Reconcile local credit costs against the authoritative book."""
        with self._connect() as db:
            db.execute("BEGIN")
            book = dict(db.execute("SELECT * FROM book WHERE id=1").fetchone())
            book.pop("id")
            costs = []
            for row in db.execute(
                    "SELECT operation_id, detail FROM events WHERE kind='CONFIRMED' ORDER BY sequence"):
                detail = json.loads(row["detail"])
                costs.append({"operation_id": row["operation_id"],
                              "amount": detail["actual_amount"],
                              "evidence_hash": detail["evidence_hash"]})
            if (len({c["operation_id"] for c in costs}) != len(costs)
                    or sum(c["amount"] for c in costs) != book["spent"]):
                raise Rejected("ECONOMIC_LEDGER_MISMATCH")
            return {"schema": "oaen.local-economic-snapshot.v1",
                    "basis": "local_ledger", "unit": "local_credit",
                    "book": book, "costs": costs}
