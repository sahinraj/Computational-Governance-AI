# M25 Durable Storage

M25 adds `SQLiteGovernanceStore`, a dependency-free transactional repository
for the single-region reference deployment. It preserves the existing
`AtomicJsonStore` and `JsonlAuditStore` adapters for compatibility and tests;
those file adapters are not concurrent production backends.

## Guarantees and boundaries

The SQLite backend provides:

- transactional JSON state records for policy, delegation, and approval state;
- optimistic revision checks that reject stale writes;
- WAL mode, full synchronous commits, foreign-key enforcement, and bounded
  busy waits;
- durable idempotency records and execution claims;
- globally monotonic database audit sequences;
- duplicate-event protection and deterministic conflict errors;
- online backup/restore through SQLite's backup API;
- configurable audit retention;
- deterministic pre-commit failpoints for recovery tests.

The backend is a single-region reference adapter. It is not a multi-region,
active-active, or highly available deployment. A pilot must use encrypted
storage, managed backups, least-privilege database access, and TLS where the
database is remote. This project does not implement custom encryption, key
management, or database credentials.

The default M24 service remains process-local for compatibility. The opt-in
`DurableGovernanceService` adapter wires pending approvals, idempotency records,
and execution claims to this repository. It preserves the service API while
making restart and multi-worker behavior explicit for the single-region
reference deployment.

Durable service behavior is fail-closed when the repository is unavailable.
Concurrent non-owners receive `request_in_progress` and never invoke a handler.
An execution claim that cannot be paired with a committed response is exposed
as `operation_uncertain`; the adapter never invents an exactly-once outcome for
an external side effect. An orphaned `claimed` record can be moved to the
terminal `unknown` state only through the explicit operator-controlled
`DurableGovernanceService.reconcile_execution()` transition; terminal results
cannot be overwritten. Operators can also inspect claims and record an operator
finding with `python -m governance operator`; see the
[operator guide](operator-guide.md#operator-cli).

## Recovery and retention

Restore backups into a new clean path, validate schema and audit sequence
continuity, verify policy hashes and approval relationships, and run the
recovery suite before accepting traffic. A pre-commit failure leaves the
previous committed revision intact. A crash after an external operation has
started remains an explicit execution outcome that requires reconciliation; a
database cannot make an arbitrary external side effect exactly once.

`purge_audit(before=...)` deletes the contiguous prefix of audit rows older
than the supplied cutoff and records how far it reached, so audit verification
can tell retention from any other deletion. It stops at the first row that is
not old enough or at the first missing sequence. Retention policy, backup frequency, and recovery objectives must be
chosen and measured for the actual deployment environment. No fixed RTO/RPO or
automatic encrypted-backup claim is made by this reference implementation.
