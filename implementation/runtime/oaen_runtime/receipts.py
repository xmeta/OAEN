"""Small encrypted receipt envelope for a trusted OAEN service.

Key custody/rotation, caller authentication, authorization-policy loading,
durable storage, networking, and actual deletion/crypto-erasure belong to the
deployment adapter. This module neither performs nor claims those operations.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
import hashlib
import json
import os
from types import MappingProxyType
from typing import Callable, Iterable, Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
class ReceiptError(ValueError):
    """A malformed, unauthorized, expired, or unauthentic receipt."""


@dataclass(frozen=True)
class ReceiptContext:
    schema: str
    root_id: str
    action_id: str
    purpose: str
def generate_key() -> bytes:
    """Generate a caller-custodied 256-bit AES key."""
    return AESGCM.generate_key(bit_length=256)
def _json(value: object) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ReceiptError("value is not finite JSON") from exc
def _decode_json(raw: bytes) -> object:
    try:
        reject = lambda value: (_ for _ in ()).throw(ValueError(value))
        return json.loads(raw.decode("utf-8"), parse_constant=reject)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ReceiptError("decrypted value is not finite JSON") from exc
def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")
def _unb64(value: object, name: str) -> bytes:
    if not isinstance(value, str):
        raise ReceiptError(f"{name} is not base64 text")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ReceiptError(f"{name} is not valid base64") from exc
    if _b64(raw) != value:
        raise ReceiptError(f"{name} is not canonical base64")
    return raw
def _check_context(context: ReceiptContext) -> None:
    if not isinstance(context, ReceiptContext):
        raise ReceiptError("context must be a ReceiptContext")
    if not all(isinstance(v, str) and v for v in asdict(context).values()):
        raise ReceiptError("receipt context fields must be non-empty text")

def _check_epoch(value: object, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ReceiptError(f"{name} must be a non-negative integer")
    return value
def seal_receipt(
    payload: Mapping[str, object],
    key: bytes,
    context: ReceiptContext,
    expires_at: int,
) -> dict:
    """Encrypt a JSON object, binding its public context with AES-GCM AAD."""
    _check_context(context)
    if not isinstance(key, bytes) or len(key) != 32:
        raise ReceiptError("key must be 256 bits")
    expires_at = _check_epoch(expires_at, "expires_at")
    if not isinstance(payload, Mapping):
        raise ReceiptError("payload must be a JSON object")
    header = {
        **asdict(context),
        "receipt_id": base64.urlsafe_b64encode(os.urandom(18)).decode("ascii"),
        "expires_at": expires_at,
    }
    nonce = os.urandom(12)
    # An encrypted random salt avoids a public, guessable payload commitment.
    plaintext = _json({"salt": _b64(os.urandom(32)), "payload": dict(payload)})
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, _json(header))
    return {
        "header": header,
        "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext),
        "ciphertext_sha256": hashlib.sha256(ciphertext).hexdigest(),
    }
def open_receipt(
    envelope: Mapping[str, object],
    key: bytes,
    context: ReceiptContext,
    *,
    now: int,
) -> dict:
    """Authenticate and decrypt an unexpired envelope using a trusted clock."""
    _check_context(context)
    now = _check_epoch(now, "now")
    if not isinstance(key, bytes) or len(key) != 32:
        raise ReceiptError("key must be 256 bits")
    try:
        header = envelope["header"]
        expected = {name: getattr(context, name) for name in asdict(context)}
        if not isinstance(header, dict) or any(
            header.get(k) != v for k, v in expected.items()
        ):
            raise ReceiptError("receipt context mismatch")
        expires_at = header["expires_at"]
        expires_at = _check_epoch(expires_at, "expires_at")
        if now >= expires_at:
            raise ReceiptError("receipt expired")
        nonce = _unb64(envelope["nonce"], "nonce")
        ciphertext = _unb64(envelope["ciphertext"], "ciphertext")
        digest = hashlib.sha256(ciphertext).hexdigest()
        if len(nonce) != 12 or digest != envelope["ciphertext_sha256"]:
            raise ReceiptError("receipt encoding or ciphertext hash mismatch")
        raw = AESGCM(key).decrypt(nonce, ciphertext, _json(header))
        wrapped = _decode_json(raw)
        if not isinstance(wrapped, dict) or not isinstance(wrapped.get("payload"), dict):
            raise ReceiptError("invalid private receipt payload")
        return wrapped["payload"]
    except (KeyError, TypeError, InvalidTag) as exc:
        raise ReceiptError("receipt authentication failed") from exc
class DisclosurePolicy:
    """Trusted immutable principal/purpose-to-field disclosure policy."""

    def __init__(self, key: bytes, grants: Mapping[tuple[str, str], Iterable[str]],
                 clock: Callable[[], int]):
        self._key = key
        self._grants = MappingProxyType({k: frozenset(v) for k, v in grants.items()})
        self._clock = clock

    def disclose(self, envelope, context, principal, purpose, requested_fields):
        requested = frozenset(requested_fields)
        allowed = self._grants.get((principal, purpose))
        if purpose != context.purpose or allowed is None or not requested.issubset(allowed):
            raise ReceiptError("disclosure denied")
        payload = open_receipt(envelope, self._key, context, now=self._clock())
        return {field: payload[field] for field in sorted(requested) if field in payload}
