# Changelog

## Unreleased

- Audit retention now removes only a contiguous prefix and records how far it
  reached, and `operator audit-verify` reads one consistent snapshot. This
  stops false findings after a full purge or a concurrent purge, and stops a
  purge from hiding an earlier unexplained deletion.
- Added the operator audit and reconciliation CLI (`python -m governance
  operator`), a Phase 6 pilot prerequisite. It opens an existing SQLite store
  without creating one and provides `summary`, `audit-verify` (sequence gaps,
  truncated tail, corrupt payloads, clock regressions, and enforce-mode
  executions without an `Allow` outcome), `audit-list`, `executions` (with a
  `--check` exit code for monitoring), `reconcile`, and `findings`.
  Reconciliation is a dry run unless `--apply` is given, requires an operator,
  reason, and verdict, refuses young claims and worker-committed outcomes, and
  records one immutable finding per claim in the same transaction as the claim
  update.
- Added Phase 7 quality gates to CI: `ruff` lint, `mypy` type checking with
  `check_untyped_defs`, and a branch-coverage floor of 80% (baseline 82.7%).
  Tool versions are pinned in `requirements-dev.txt`; settings live in
  `pyproject.toml`.
- Fixed an M28 clock-skew check (`policy-expiry`) that sat after a `return`
  and never ran. It now runs, and `reports/m28-assurance.json` reports 302
  checks instead of 301.
- Policy inheritance no longer raises `TypeError` when a parent and child
  constraint compare a number with a string; the child is rejected as
  unprovable instead.
- Fixed a constraint bypass: caller-supplied tool parameters could shadow
  trusted fields (`actor.authority_level`, `actor.class`, `actor.id`,
  `budget_used`, `now`, `prior_approvals_count`) in policy constraints.
  Trusted actor and context fields now always win; added unit and
  service-level regression tests.
- Added the M32 reproducibility package: `python -m evaluation.reproduce`
  regenerates every report, verifies inputs and outputs against a hashed,
  timestamp-free `reports/MANIFEST.json`, and fails on unregistered or drifted
  evidence. Added a GovernanceBench datasheet, reproducibility guide, tests,
  and a CI gate.
- Added the opt-in `DurableGovernanceService` integration for M24/M25,
  including restart-safe idempotency, durable approval continuation,
  cross-worker execution claims, and explicit uncertain-outcome handling.
- Added issue #29 acceptance coverage for restart, concurrent ownership, approval
  recovery, credential exclusion, and handler-failure recovery.
- Hardened review paths with scoped execution claims, explicit orphan-claim
  reconciliation, and retry-safe durable-commit recovery.
- Added M29's versioned realistic operational corpus, webhook and message-queue
  adapter contract tests, deterministic benchmark report, and CI validation.
- Added M30's explicit threat model and deterministic red-team suite covering
  replay, identity substitution, policy downgrade, stale approvals, approval
  collusion, confused-deputy behavior, and uncertain-outcome recovery.
- Hardened secure quorum approvals so one verified identity cannot satisfy
  multiple approval roles; restored snapshots reject reused approver identities.

- Hardened secure approval workflows so caller-constructed identities cannot
  approve actions; authenticated denials now retain identity provenance.
- Added the M24 versioned HTTP/JSON service boundary, process-local
  idempotency, authenticated approval continuation, a transport-independent
  Python SDK, local HTTP runner, contract tests, and service API guidance.
- Added the M25 SQLite transactional repository with optimistic revisions,
  durable idempotency and execution claims, monotonic audit sequences,
  backup/restore, retention, migration schema, and crash/concurrency tests.
- Added M26 redacted decision observability with stable correlation and decision
  IDs, approval/execution/replay/recovery events, local JSONL export, metrics,
  and configurable secret classification.
- Added M27 policy lifecycle and controlled rollout primitives: auditable draft,
  validation, simulation, quorum approval, canary evaluation, environment
  promotion, rollback, expiry monitoring, fail-closed expiry behavior, and a
  reference `policy-rollout` CLI workflow.
- Hardened M27 review findings by binding canaries to manager-recorded evidence,
  enforcing distinct production roles, activating CLI baselines, and tracking
  supersession and expiry per environment.
- Added M28 deterministic adversarial assurance with seeded property traces,
  bounded malformed-input fuzzing, selected mutation detection, clock/expiry
  boundary checks, SQLite crash injection, reproducible JSON evidence, and CI
  validation.

## 0.3.0 — 2026-08-09

- Added versioned, implementation-independent conformance envelopes and a
  black-box transcript runner.
- Added atomic JSON snapshots for delegation and approval state plus fsynced
  append-only audit recovery with fail-closed corruption handling.
- Added seeded model-based assurance: 1,000 traces, 12,000 invariant checks,
  and deliberate invalid-transition detection.
- Added named-role approval quorums with distinct votes and additive protocol
  fields while preserving single-role approval compatibility.
- Added the `python -m governance` CLI for policy validation, tool-call
  decisions, audit replay, conformance, and assurance reports.
- Promoted package metadata and citation to v0.3.0.

## 0.2.0 — 2026-08-08

- Expanded GovernanceBench to 30 scenarios and 39 labeled trace steps.
- Added deterministic delegation authority proofs and scope attenuation.
- Added versioned, redacted audit events, JSONL export, and replay drift detection.
- Added bounded human approval requests with expiry and single-use resume.
- Added a typed tool-boundary runtime adapter with enforce-mode fail-closed
  behavior and request idempotency.
- Added performance checks, security guidance, and supported-package release
  metadata.
