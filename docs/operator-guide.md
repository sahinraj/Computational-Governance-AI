# Operator Guide

This guide describes the supported reference deployment boundary after M26.

## Deployment modes

| Mode | Use | Durability |
| --- | --- | --- |
| In-memory service | Unit tests and local experiments | Process lifetime only |
| JSON/JSONL adapters | Compatibility, CLI, and recovery fixtures | File-level atomicity/fsync; no concurrent service coordination |
| SQLiteGovernanceStore | Single-region reference or pilot preparation | Transactional state, revisions, audit sequence, backup/restore |

Active-active, multi-region failover, hosted control-plane operation, and
general high-availability claims are outside this project. The service must
fail closed when its configured durable backend is unavailable or its schema is
unknown.

## Installation and startup

1. Use Python 3.10–3.12 and install the project plus development requirements.
2. Place the SQLite database on a durable, access-controlled, encrypted volume.
3. Run schema initialization through `SQLiteGovernanceStore(path)` before
   accepting traffic; schema version `1.0` is validated at startup.
4. Configure a real provider-backed identity verifier. The signed test
   provider is for fixtures only.
5. Register only explicit capability handlers. Missing handlers fail closed.
6. Start the M24 HTTP service in enforce mode and verify a readiness check that
   opens the database and reads its schema version.
7. Configure the M26 telemetry collector and confirm that local events contain
   correlation/decision IDs while raw credentials and tool parameters are absent.

Database credentials, remote TLS settings, and encryption keys belong in a
secret manager or deployment environment. They must not be committed.

## Backup, retention, and incidents

Use `SQLiteGovernanceStore.backup()` so the online backup API captures a
consistent database, including WAL state. Protect backup files with the same
access controls and encryption policy as the live database. Restore into a new
clean path, validate schema and audit sequence continuity, verify policy hashes
and approval relationships, and run the recovery suite before switching
traffic.

Retention must be explicit and auditable. Do not delete active policy state,
pending approvals, or unresolved execution claims. On database outage, schema
mismatch, corrupt backup, identity compromise, or policy/audit mismatch, keep
the service fail-closed, preserve the database and logs, and reconcile any
external operation whose outcome is unknown.

Record measured recovery time and data-loss observations for the actual
environment; this project does not promise fixed RTO or RPO values.

## Operator CLI

`python -m governance operator` works directly on a `SQLiteGovernanceStore`
file. It does not start the service, load a policy, or need credentials, so it
can run from a maintenance host against a live store or a restored backup. It
refuses a path that does not exist or is not a governance store with schema
`1.0`, instead of creating an empty store that would make every check pass.

Every command prints JSON. Only `reconcile --apply` writes to the store.

| Command | Purpose | Exit code |
| --- | --- | --- |
| `summary` | Audit counts by decision, outcome, mode, and capability; execution claims and request reservations by status; reconciliation backlog | 0 |
| `audit-verify` | Integrity pass over the audit table | 0 clean, 1 findings |
| `audit-list` | Filter audit events by sequence, actor, capability, decision, and time; `--format jsonl` for export | 0 |
| `executions` | Classify every execution claim by what an operator must do | 0, or 1 with `--check` when any claim needs reconciliation |
| `reconcile` | Record an operator finding for one claim | 0 |
| `findings` | List recorded reconciliation findings | 0 |

Any refused or failed command prints `{"error": ...}` to stderr and exits 2.

### Audit verification

`audit-verify` reports:

- **gaps**: missing audit sequences that retention does not explain.
  `purge_audit` removes only a contiguous prefix of the sequence and records
  the highest sequence it removed (`purged_through`), so rows missing at or
  below it are retention, not gaps. Retention stops at the first row that is
  too new or the first missing sequence: an old row behind a newer one is kept
  until the rows before it expire, and a hole stops retention until an
  operator investigates it. Stores purged before
  this marker existed have none, so only a missing prefix is tolerated there.
- **tail_truncated**: the highest sequence SQLite ever issued is above both the
  last retained row and `purged_through`, so the newest events were deleted.
  A store whose events have all expired through retention is not flagged.
- **corrupt**: rows whose payload does not decode to a valid audit event or
  whose event id does not match the row.
- **unsupported_versions**: events with an unknown event version.
- **clock_regressions**: rows whose `created_at` is earlier than the row before.
- **unauthorized_executions**: enforce-mode events with `executed: true` and an
  outcome other than `Allow`. Shadow-mode executions are counted separately
  and are not violations, because shadow mode executes by design.

All reads happen in one SQLite read snapshot, so a purge or append from
another process during verification cannot produce a false finding. Run it
after every restore and on a schedule. A non-zero exit is an incident.

### Execution claims

`executions` puts every claim in one state:

| State | Meaning |
| --- | --- |
| `in_flight` | Claimed less than `--stale-after` seconds ago (default 300); a worker may still own it |
| `needs_reconciliation` | Claimed for longer than `--stale-after`, or marked `unknown` after a handler failure, with no finding yet |
| `reconciled` | An operator finding is recorded |
| `succeeded` / `failed` | A worker committed the outcome |

Decision claims also show their request reservation, so you can see that the
client's idempotency key is still `in_progress`.

`executions --check` exits 1 while any claim needs reconciliation, which makes
it suitable for a cron job or monitoring probe.

### Reconciliation

The store cannot know whether an external side effect happened before a worker
stopped. Reconciliation records what the operator found when they checked the
external system:

1. Run `executions --state needs_reconciliation` and copy the claim's `scope`
   and `key`.
2. Check the external system (deploy log, payment processor, ticket queue).
3. Run `reconcile` without `--apply` and review the planned finding.
4. Run it again with `--apply`.

```bash
python -m governance operator reconcile --store governance.db \
  --scope service:execution:decision --key deploy-1842 \
  --verdict failed --operator oncall-alice \
  --reason "deploy log shows rollout never started" \
  --evidence INC-311 --apply
```

`--verdict` is `succeeded` (the operation happened), `failed` (it did not), or
`unknown` (the check could not tell). The rules:

- A `claimed` row takes the verdict as its terminal status and the finding as
  its outcome.
- An `unknown` row keeps its status and outcome; the finding is added beside
  it.
- Worker-committed `succeeded` or `failed` rows are refused.
- Claims younger than `--min-age` seconds (default 300) are refused, so an
  operator cannot finalize a claim that a live worker still owns.
- Each claim accepts one finding. The claim update and the finding are written
  in one transaction. Findings are stored as `execution_reconciliation` state
  records and are listed by `findings`.

Reconciliation does not release the request's idempotency key. A client retry
with the same key still fails closed with `operation_uncertain` and cannot run
the operation again. If the work must be redone after a `failed` verdict, the
caller submits a new request with a new idempotency key, which goes through
governance again.

`DurableGovernanceService.reconcile_execution()` remains available for
in-process use; it marks an orphaned claim `unknown` without a finding.

## Pre-deployment checklist

- [ ] Enforce mode and a production identity provider are configured.
- [ ] Database volume and backups use established encryption tools.
- [ ] Database access is least-privilege and TLS-protected when remote.
- [ ] Backup and restore have been rehearsed in the deployment environment.
- [ ] Retention and audit-archive policy is approved.
- [ ] Recovery and external-operation reconciliation procedures are documented.
- [ ] `operator audit-verify` and `operator executions --check` run on a schedule and alert on a non-zero exit.
- [ ] No test credentials or unmanaged database credentials are deployed.
- [ ] Telemetry output is access-controlled, redacted, and monitored for exporter failures.
