# OAEN transactional runtime reference

Python 3.11+, SQLite on local disk, and `cryptography==50.0.0`. This is a trusted
service library; the Planner must not import it or access its database/keys.
See [ADR-001](../../docs/decisions/001-transactional-execution-kernel.md) and
specification Section 26.6 for the trust boundary and deployment requirements.

From the repository root:

```sh
python -m pip install -r implementation/runtime/requirements.txt
python -m unittest tests.test_runtime_kernel tests.test_receipt_envelope
python -m unittest tests.test_executor
```

## Kernel API

Add `implementation/runtime` to the service's Python import path, then import
`Kernel`, `Rejected`, and `RemoteEvidence` from `oaen_runtime.kernel`.

```python
kernel = Kernel.bootstrap("ledger.sqlite", balance=1000, reserve=200,
                          per_action=100, per_day=300, providers=["qualified-a"])
generation = kernel.acquire_generation(expected=0)
action = kernel.prepare("job-1", "qualified-a", {"task": "example"}, 80, generation)
ticket = kernel.dispatch("job-1", generation)
# Only now may a trusted adapter call the provider. Verify the payload against
# ticket['request_hash']; transmit ticket['operation_key'] and generation.
kernel.unknown("job-1", generation)  # e.g. ambiguous network timeout
```

`bootstrap` refuses to overwrite an existing path; reopen with `Kernel(path)`.
Money is nonnegative integer atomic units <= 2**63-1; proposed costs are positive.
Operation IDs and provider names are nonempty strings <= 256 characters.
`prepare` returns the same record for the same identity/payload/cost. Changed
arguments reject. `dispatch` returns a committed SUBMITTED ticket exactly once
locally; it does not perform networking. `cancel` releases only PREPARED work.

`resolve(id, generation, RemoteEvidence(...))` is a privileged adapter method.
Evidence binds `provider`, `operation_key`, `request_hash`, `outcome`, actual
`amount`, and a stable `reference`. CONFIRMED requires final actual cost no greater
than the reserved maximum. NOT_EXECUTED requires zero cost and authoritative proof
that even an old delayed request cannot execute. A reference string is not proof.

`restrict(generation, per_action=..., per_day=..., pause=...)` only tightens policy.
No restart, timer or generation change lifts a pause. `snapshot()`, `get(id)` and
`events()` expose private service diagnostics. Errors reject transitions without
partial accounting changes. SQLite busy/I/O errors also abort and must be handled
by the service without sending an uncommitted operation.

Clock regression checking has integer-second precision. Daily accounting follows
UTC reservation day, not billing day. UNKNOWN holds
funds across midnight. Reopening never grants permission to replay SUBMITTED.
No top-up, earned-capital attestation, external finality, authentication, distributed
consensus, storage rollback protection or root-policy expansion is implemented.
The reference requires DELETE rollback journaling with synchronous EXTRA.
Use the SQLite backup API or stop all access before taking a consistent backup;
never copy only the live database file. Restoring a backup requires external reconciliation
and fencing before execution; do not bootstrap a replacement to bypass lost state.

## Qualified adapter execution

Use `Executor` from `oaen_runtime.executor` for a PREPARED operation, in place of
the low-level dispatch/unknown calls above:

```python
executor = Executor(kernel, {"qualified-a": authenticated_adapter})
result = executor.execute("job-1", {"task": "example"}, generation)
# After an inconclusive result or UncertainExecution, query without resubmission:
result = executor.reconcile("job-1", generation)
```

The registry is supplied by the trusted service and copied at construction. The
Executor serializes the proposed payload into immutable bytes with `encode_request`,
checks the reservation hash, commits SUBMITTED, then calls `submit(DispatchRequest)`.
The body is canonical JSON containing `provider`, `amount` (maximum atomic cost),
and `payload`. The adapter must preserve these semantics and bind the operation
key and current generation at the external sink. The common wrapper prevents
accidental payload changes before submission; it cannot constrain malicious code
inside a trusted adapter or make an unfenced provider safe.

Adapters implement `submit(request)` and a strictly read-only `lookup(reference)`.
They return a verified `RemoteEvidence` or `None` for an inconclusive result.
`OperationReference` carries identity/key/hash/current generation without the
private payload, allowing recovery without restoring cleartext task data.
Do not map a provider's raw success/not-found response directly to final evidence.

Timeouts, None and rejected/malformed submission evidence raise `UncertainExecution`
with a generic message; execute only returns a verified terminal record. A read-only
reconcile poll may return UNKNOWN when lookup is inconclusive. Reconciliation never calls
submit, and repeated execute rejects without resending. Process interruption can
leave SUBMITTED; it has the same held liability as UNKNOWN. A concurrent generation
takeover can prevent the old owner from marking UNKNOWN, so the new owner must
reconcile SUBMITTED too. Terminal records cannot be reconciled again through this
wrapper; use `kernel.get` to read them. No sleep, retry loop, provider failover,
credential management or network implementation is hidden in this API.

A generation change after dispatch commit can occur before the adapter receives
the request. Only external sink fencing can reject that old request; an extra
local generation check cannot eliminate this race. UncertainExecution also covers
failure to record UNKNOWN (storage failure or concurrent terminal settlement).
The service must inspect the private journal/current record and provide protected
operational logging; it must not infer that an exception undoes a remote effect.

## Private receipts

`ReceiptContext`, `generate_key`, `seal_receipt`, `open_receipt` and
`DisclosurePolicy` are in `oaen_runtime.receipts`. Supply an externally managed
key and trusted clock; the library does not persist keys. Context is public and
must contain opaque identifiers. Only ciphertext hashes may be published.
Bind authenticated principals to a service-owned immutable field policy, then call
`disclose`; never expose raw decryption or caller-selected principals as an API.
Expiry denies access but does not delete ciphertext or destroy retained keys.
