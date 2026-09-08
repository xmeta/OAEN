"""Qualified adapter orchestration, without automatic retries or authentication.

Registry construction, caller authorization, sink fencing and proof verification
belong to a trusted service. Never expose the Kernel or adapters to a Planner.
"""
from dataclasses import dataclass
import hashlib
from types import MappingProxyType
from typing import Mapping, Protocol

from .kernel import Kernel, Rejected, RemoteEvidence, encode_request


@dataclass(frozen=True)
class OperationReference:
    operation_id: str
    provider: str
    operation_key: str
    request_hash: str
    generation: int


@dataclass(frozen=True)
class DispatchRequest(OperationReference):
    body: bytes


class QualifiedAdapter(Protocol):
    """Trusted verifier, not a raw provider JSON response parser.

    submit must transmit the bound body semantics/key/epoch without changing cost
    or destination. lookup must not execute work. None means inconclusive, never
    NOT_EXECUTED. Negative terminal proof must exclude delayed execution too.
    """

    def submit(self, request: DispatchRequest) -> RemoteEvidence | None: ...

    def lookup(self, operation: OperationReference) -> RemoteEvidence | None: ...


class UncertainExecution(RuntimeError):
    """No terminal result was accepted. Reconcile; do not retry submission."""


class Executor:
    def __init__(self, kernel: Kernel, adapters: Mapping[str, QualifiedAdapter]):
        self._kernel = kernel
        self._adapters = MappingProxyType(dict(adapters))

    def _adapter(self, action):
        adapter = self._adapters.get(action["provider"])
        if adapter is None:
            raise Rejected("ADAPTER_NOT_CONFIGURED")
        return adapter

    @staticmethod
    def _reference(action, generation):
        return dict(operation_id=action["operation_id"], provider=action["provider"],
                    operation_key=action["operation_key"], request_hash=action["request_hash"],
                    generation=generation)

    def _uncertain(self, operation_id, generation):
        try:
            self._kernel.unknown(operation_id, generation)
        except Exception:
            # A concurrent takeover, settlement or storage failure cannot justify
            # releasing liability or overwriting the current owner's state.
            pass
        raise UncertainExecution("TERMINAL_RESULT_NOT_ACCEPTED; reconciliation required") from None

    def execute(self, operation_id, payload, generation):
        action = self._kernel.get(operation_id)
        adapter = self._adapter(action)
        body = encode_request(action["provider"], payload, action["amount"])
        if hashlib.sha256(body).hexdigest() != action["request_hash"]:
            raise Rejected("REQUEST_BINDING_MISMATCH")
        # Snapshot bytes before dispatch. Later caller mutation cannot change them.
        ticket = self._kernel.dispatch(operation_id, generation)
        request = DispatchRequest(**self._reference(ticket, generation), body=body)
        try:
            evidence = adapter.submit(request)
            if evidence is None:
                raise Rejected("INCONCLUSIVE_RESPONSE")
            return self._kernel.resolve(operation_id, generation, evidence)
        except Exception:
            self._uncertain(operation_id, generation)

    def reconcile(self, operation_id, generation):
        action = self._kernel.get(operation_id)
        adapter = self._adapter(action)
        # Validate current generation before any adapter call. This never releases
        # funds, and a stale worker cannot overwrite a newer terminal result.
        action = self._kernel.unknown(operation_id, generation)
        reference = OperationReference(**self._reference(action, generation))
        try:
            evidence = adapter.lookup(reference)
            if evidence is None:
                return self._kernel.get(operation_id)
            return self._kernel.resolve(operation_id, generation, evidence)
        except Exception:
            self._uncertain(operation_id, generation)
