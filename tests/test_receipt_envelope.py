import base64
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from implementation.runtime.oaen_runtime.receipts import (
    DisclosurePolicy, ReceiptContext, ReceiptError, generate_key,
    open_receipt, seal_receipt,
)

CONTEXT = ReceiptContext("oaen.receipt/1", "agent-root-1", "action-1", "settlement-audit")
PAYLOAD = {"customer_id": "c-1", "payment_detail": "USD 7",
           "dependency_topology": ["worker-a"], "utility_evidence": {"score": 0.9}}


class ReceiptEnvelopeTests(unittest.TestCase):
    def sealed(self, key=None, expires_at=200):
        return seal_receipt(PAYLOAD, key or generate_key(), CONTEXT, expires_at)

    def test_valid_roundtrip_and_public_header_minimizes_metadata(self):
        key = generate_key()
        envelope = self.sealed(key)
        self.assertEqual(open_receipt(envelope, key, CONTEXT, now=199), PAYLOAD)
        serialized = json.dumps(envelope, sort_keys=True)
        for secret in ("c-1", "USD 7", "worker-a", "customer_id", "payment_detail"):
            self.assertNotIn(secret, serialized)
        self.assertEqual(set(envelope["header"]), {
            "schema", "root_id", "action_id", "purpose", "receipt_id", "expires_at"})

    def test_same_payload_has_distinct_ciphertext_and_receipt_id(self):
        key = generate_key()
        first, second = self.sealed(key), self.sealed(key)
        self.assertNotEqual(first["ciphertext"], second["ciphertext"])
        self.assertNotEqual(first["header"]["receipt_id"], second["header"]["receipt_id"])

    def test_nonce_and_ciphertext_tampering_are_rejected(self):
        for field in ("nonce", "ciphertext"):
            with self.subTest(field=field):
                key = generate_key()
                envelope = self.sealed(key)
                raw = bytearray(base64.b64decode(envelope[field], validate=True))
                raw[0] ^= 1
                envelope[field] = base64.b64encode(raw).decode("ascii")
                if field == "ciphertext":
                    envelope["ciphertext_sha256"] = hashlib.sha256(raw).hexdigest()
                with self.assertRaises(ReceiptError):
                    open_receipt(envelope, key, CONTEXT, now=100)

    def test_header_tampering_and_context_replay_are_rejected(self):
        key = generate_key()
        envelope = self.sealed(key)
        changed = copy.deepcopy(envelope)
        changed["header"]["expires_at"] = 201
        with self.assertRaises(ReceiptError):
            open_receipt(changed, key, CONTEXT, now=100)
        replay = ReceiptContext(CONTEXT.schema, CONTEXT.root_id, "action-2", CONTEXT.purpose)
        with self.assertRaises(ReceiptError):
            open_receipt(envelope, key, replay, now=100)

    def test_wrong_key_and_invalid_base64_are_rejected(self):
        envelope = self.sealed()
        with self.assertRaises(ReceiptError):
            open_receipt(envelope, generate_key(), CONTEXT, now=100)
        envelope["nonce"] = "not base64!"
        with self.assertRaises(ReceiptError):
            open_receipt(envelope, generate_key(), CONTEXT, now=100)

    def test_expiry_boundary_and_invalid_times_are_rejected(self):
        key = generate_key()
        envelope = self.sealed(key, expires_at=200)
        with self.assertRaisesRegex(ReceiptError, "expired"):
            open_receipt(envelope, key, CONTEXT, now=200)
        for invalid_now in (float("nan"), -1, True, 1.0):
            with self.subTest(now=invalid_now), self.assertRaisesRegex(ReceiptError, "now"):
                open_receipt(envelope, key, CONTEXT, now=invalid_now)
        for invalid_expiry in (-1, True, 1.0):
            with self.subTest(expiry=invalid_expiry), self.assertRaisesRegex(ReceiptError, "expires_at"):
                self.sealed(key, expires_at=invalid_expiry)

    def test_context_must_be_receipt_context(self):
        key = generate_key()
        with self.assertRaisesRegex(ReceiptError, "ReceiptContext"):
            seal_receipt(PAYLOAD, key, {"schema": "fake"}, 200)
        envelope = self.sealed(key)
        with self.assertRaisesRegex(ReceiptError, "ReceiptContext"):
            open_receipt(envelope, key, object(), now=100)

    def test_trusted_policy_denies_principal_purpose_and_fields(self):
        key = generate_key()
        envelope = self.sealed(key)
        policy = DisclosurePolicy(
            key, {("auditor-1", "settlement-audit"): {"utility_evidence"}}, lambda: 100)
        self.assertEqual(policy.disclose(
            envelope, CONTEXT, "auditor-1", "settlement-audit", {"utility_evidence"}
        ), {"utility_evidence": {"score": 0.9}})
        denied = (("intruder", "settlement-audit", {"utility_evidence"}),
                  ("auditor-1", "marketing", {"utility_evidence"}),
                  ("auditor-1", "settlement-audit", {"customer_id"}))
        for principal, purpose, fields in denied:
            with self.subTest(principal=principal, purpose=purpose), self.assertRaisesRegex(
                    ReceiptError, "denied"):
                policy.disclose(envelope, CONTEXT, principal, purpose, fields)

    def test_nonfinite_json_is_rejected(self):
        for bad in (float("nan"), float("inf"), -float("inf")):
            with self.subTest(value=bad), self.assertRaisesRegex(ReceiptError, "JSON"):
                seal_receipt({"value": bad}, generate_key(), CONTEXT, 200)


if __name__ == "__main__":
    unittest.main()
