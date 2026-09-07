from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json


SENSITIVE_RECEIPT_FIELDS = {
    "customer_id",
    "provider_identity",
    "task_domain",
    "payment_detail",
    "dependency_topology",
    "prompt",
    "output",
}


def canonical_hash(payload: dict) -> str:
    raw = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class Checkpoint:
    version: int
    state: dict
    previous_hash: str | None
    state_hash: str

    @classmethod
    def create(
        cls,
        version: int,
        state: dict,
        previous_hash: str | None,
    ) -> "Checkpoint":
        return cls(
            version=version,
            state=state,
            previous_hash=previous_hash,
            state_hash=canonical_hash(state),
        )


def restore_checkpoint(checkpoint: Checkpoint) -> dict:
    if canonical_hash(checkpoint.state) != checkpoint.state_hash:
        raise ValueError("checkpoint integrity failure")
    return json.loads(json.dumps(checkpoint.state))


def rollback_to(
    checkpoints: list[Checkpoint],
    target_version: int,
) -> dict:
    matches = [c for c in checkpoints if c.version == target_version]
    if len(matches) != 1:
        raise ValueError("checkpoint version not uniquely available")
    return restore_checkpoint(matches[0])


@dataclass(frozen=True)
class DCAQualification:
    agent_root_id: str
    service_id: str
    runtime_id: str
    model_id: str
    allowed_capabilities: frozenset[str]
    valid_until_epoch: int
    privacy_pass: bool


def activate_dca(
    qualification: DCAQualification,
    now_epoch: int,
    requested_capabilities: set[str],
    artifact_signature_valid: bool,
) -> dict:
    if not artifact_signature_valid:
        raise ValueError("artifact signature invalid")
    if now_epoch > qualification.valid_until_epoch:
        raise ValueError("qualification expired")
    if not qualification.privacy_pass:
        raise ValueError("privacy qualification failed")
    if not requested_capabilities.issubset(
        qualification.allowed_capabilities
    ):
        raise ValueError("requested capability outside DCA scope")

    return {
        "agent_root_id": qualification.agent_root_id,
        "service_id": qualification.service_id,
        "runtime_id": qualification.runtime_id,
        "model_id": qualification.model_id,
        "continuity_mode": "DISTILLED",
        "active_capabilities": sorted(requested_capabilities),
    }


def make_receipt(
    receipt_type: str,
    settlement_reference: str,
    verification_state: str,
    epoch: int,
    lineage_commitment: str,
    private_payload: dict,
) -> dict:
    private_commitment = canonical_hash(private_payload)
    public = {
        "receipt_hash": canonical_hash(
            {
                "type": receipt_type,
                "settlement_reference": settlement_reference,
                "epoch": epoch,
                "private_commitment": private_commitment,
            }
        ),
        "receipt_type": receipt_type,
        "settlement_commitment": canonical_hash(
            {"settlement_reference": settlement_reference}
        ),
        "minimal_verification_state": verification_state,
        "epoch": epoch,
        "lineage_commitment": lineage_commitment,
        "private_payload_commitment": private_commitment,
    }

    leaked = SENSITIVE_RECEIPT_FIELDS.intersection(public)
    if leaked:
        raise AssertionError(f"sensitive fields in public receipt: {leaked}")

    return {
        "public": public,
        "private": private_payload,
    }


def verify_private_payload(
    public_receipt: dict,
    private_payload: dict,
) -> bool:
    return (
        canonical_hash(private_payload)
        == public_receipt["private_payload_commitment"]
    )


def selective_disclosure(
    private_payload: dict,
    requested_fields: set[str],
) -> dict:
    return {
        key: private_payload[key]
        for key in sorted(requested_fields)
        if key in private_payload
    }


def retention_state(
    created_epoch: int,
    now_epoch: int,
    ttl_epochs: int,
) -> str:
    if ttl_epochs < 0:
        raise ValueError("negative retention period")
    return (
        "DELETE"
        if now_epoch >= created_epoch + ttl_epochs
        else "RETAIN_ENCRYPTED"
    )


def evidence() -> dict:
    cp1 = Checkpoint.create(
        1,
        {"task_cursor": 10, "balance_cache": 500},
        None,
    )
    cp2 = Checkpoint.create(
        2,
        {"task_cursor": 14, "balance_cache": 450},
        cp1.state_hash,
    )

    qualification = DCAQualification(
        agent_root_id="agent-root-01",
        service_id="service-audit-01",
        runtime_id="runtime-distilled-7",
        model_id="model-distilled-3",
        allowed_capabilities=frozenset(
            {"read", "analyze", "checkpoint"}
        ),
        valid_until_epoch=200,
        privacy_pass=True,
    )
    activation = activate_dca(
        qualification,
        now_epoch=150,
        requested_capabilities={"read", "analyze"},
        artifact_signature_valid=True,
    )

    private_payload = {
        "customer_id": "customer-secret-17",
        "task_domain": "private-contract-review",
        "payment_detail": "invoice-raw-detail",
        "dependency_topology": ["agent-a", "agent-b"],
        "utility_evidence": {"score": 0.9},
    }
    receipt = make_receipt(
        "Paid Work Receipt",
        "settlement-commitment-01",
        "verified",
        150,
        "lineage:abc",
        private_payload,
    )

    return {
        "schema": "oaen-continuity-privacy-evidence/1",
        "checkpoint": {
            "restored_latest": restore_checkpoint(cp2),
            "rollback_v1": rollback_to([cp1, cp2], 1),
            "latest_hash": cp2.state_hash,
        },
        "dca": {
            "activation": activation,
            "identity_runtime_model_distinct": (
                activation["agent_root_id"]
                != activation["runtime_id"]
                != activation["model_id"]
            ),
            "qualification_valid_until_epoch": (
                qualification.valid_until_epoch
            ),
        },
        "receipt": {
            "public": receipt["public"],
            "private_commitment_verified": verify_private_payload(
                receipt["public"],
                receipt["private"],
            ),
            "selective_disclosure": selective_disclosure(
                receipt["private"],
                {"utility_evidence"},
            ),
            "public_sensitive_field_intersection": sorted(
                SENSITIVE_RECEIPT_FIELDS.intersection(
                    receipt["public"].keys()
                )
            ),
            "retention_at_160": retention_state(150, 160, 20),
            "retention_at_170": retention_state(150, 170, 20),
        },
    }


if __name__ == "__main__":
    print(json.dumps(evidence(), indent=2, sort_keys=True))
