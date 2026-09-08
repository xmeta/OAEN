# ADR-002: Centralize qualified adapter dispatch and reconciliation

Status: Accepted for the reference service library, 2026-09-08.

ADR-001 required adapters to verify payload bindings and persist submission before
networking, but left each integration to implement the orchestration. That creates
avoidable opportunities for mutable payload changes or unsafe timeout handling.

The Executor now owns canonical request encoding, hash comparison, dispatch commit,
adapter submission and evidence settlement. It sends immutable request bytes to a
service-owned adapter registry. Recovery uses a separate lookup-only reference
without task payload. Exceptions and inconclusive responses retain liability;
there is no automatic resubmission. A stale generation cannot settle or overwrite
a newer owner's record. Generation None is rejected explicitly rather than relying
on database NOT NULL constraints to roll back invalid transitions.

Adapters remain trusted proof verifiers and sink integrations. The Executor is
not caller authentication, a network client, a provider sandbox, or an external
exactly-once implementation. Low-level Kernel methods remain available for tests
and trusted integrations; service operators should use this common execution path.

Integration tests use a recording adapter with real SQLite state to exercise
committed-before-submit ordering, payload mutation, timeout, malformed evidence,
interruption, takeover during a remote call, and lookup-only reconciliation.
