# ADR-001: One transactional kernel for authority, reservations and effects

Status: Accepted for the local reference implementation, 2026-09-08.

## Context

Independent policy, vault and retry components can each pass a unit test while
allowing a double effect after a crash or concurrent sessions exceeding a shared
budget. Advisory market scores must not be able to manufacture spending authority.

## Decision

Keep the three-ledger research model and market extensions outside the execution
trust boundary. Put generation checking, reduce-only policy, aggregate reservation,
and an append-only application event journal in one SQLite transaction. Persist
SUBMITTED before any adapter network call. An ambiguous result holds the maximum
liability until a qualified adapter establishes terminal evidence. No automatic
retry or cross-provider replay is supported by this reference.

Use integer accounting for a finite prefunded envelope. This is not an earned
capital classifier or full double-entry settlement ledger. Encrypt private
receipts using an established AES-GCM implementation and separate trusted
disclosure policy from requested fields.

## Alternatives and consequences

- Separate services/outboxes were deferred: they add distributed coordination
  before the local invariants are established. A durable outbox alone cannot
  guarantee an external effect happens exactly once.
- Automatic timeout retry was rejected: a lost response says nothing about
  remote execution. Safety can require indefinite reconciliation or a halt.
- A new consensus/token layer was rejected: it does not repair the authority
  boundary and expands the trusted machinery.
- SQLite with DELETE rollback journaling and synchronous EXTRA is a local
  reference choice. WAL is deliberately excluded because unpatched SQLite
  versions have a concurrent WAL-reset corruption bug. Deployment HA needs a
  qualified transactional store and external sink fencing.
- The journal is private and transactional, not tamper-proof against its owner.
  DB rollback protection, identity authentication, KMS, threshold governance,
  provider adapters and production operations remain explicit integration work.

## Verification

Independent tests exercise concurrent SQLite connections, process death using
`os._exit`, reopening the durable journal, UTC rollover, reserve conservation,
stale generations, conflicting terminal evidence, encrypted payload tampering,
disclosure denial and expiry. These tests do not advance external launch gates.

## Sources

- [SQLite transactions](https://www.sqlite.org/lang_transaction.html)
- [SQLite WAL and deployment constraints](https://www.sqlite.org/wal.html)
- [AWS retry and idempotency semantics](https://aws.amazon.com/builders-library/making-retries-safe-with-idempotent-APIs/)
- [cryptography 50 AES-GCM](https://cryptography.io/en/50.0.0/hazmat/primitives/aead/)
