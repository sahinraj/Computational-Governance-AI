# Professionalization Roadmap

**Project:** Computational Governance for Autonomous Systems
**Current release:** v0.3.0
**Current state:** Phase 4 and the M24/M25 durable service integration
follow-up are complete at the reference-library boundary. In Phase 5, M28,
M29, M30, and M32 are complete; M31 (independent security review) is open and
needs a reviewer outside the project.
**Roadmap date:** 2026-08-14 (status updated 2026-12-12)

## North-star direction

Turn the research reference implementation into an auditable policy-enforcement
and approval control plane for autonomous-agent tool execution.

The project should remain deliberately narrow. It is not becoming a general
agent framework, model-training system, or generic workflow platform. The
load-bearing boundary is:

```text
Agent or runtime
    -> authenticated tool gateway
    -> governance decision engine
    -> policy, identity, approval, and audit systems
    -> approved tool execution
```

## Starting point: v0.3

Completed capabilities:

- Frozen Foundations v1 formal model
- Runtime policy compiler and interceptor
- Delegation, attenuation, expiry, revocation, and authority proofs
- Versioned audit events and deterministic replay
- Bounded human approval and named-role quorum approval
- Versioned conformance protocol and black-box fixtures
- Local crash-safe state snapshots and append-only audit recovery
- Seeded model assurance: 1,000 traces and 12,000 invariant checks
- Runtime-agnostic GovernanceBench: 30 scenarios and 39 trace steps
- Python CLI, CI matrix, CodeQL, protected `main`, and GitHub Pages

The project is not yet a general production-ready or highly available control
plane. The remaining gaps are service integration with durable state,
observability, policy lifecycle controls, independent security evidence, and a
real-world pilot.

## Phase 4 — Production Trust Boundary

**Suggested duration:** 6–8 weeks
**Objective:** Build the smallest credible production kernel around the
existing deterministic governance engine.

| Milestone | Objective | Dependency |
|---|---|---|
| M22 | Stable policy and protocol versioning | None; first |
| M23 | Cryptographic workload and actor identity | M22 |
| M24 | Service API and production SDK | M22, M23 |
| M25 | Transactional durable storage | M22, M23 |
| M26 | Observability and decision telemetry | M24, M25 |
| M27 | Policy lifecycle and controlled rollout | M22–M26 |

### M22 — Stable policy and protocol versioning

Deliver policy IDs, versions, content hashes, provenance, compatibility rules,
migrations, semantic diffs, bundle import/export, rollback protection, and
backward-compatibility tests for protocol v1.

**Boundary:** Do not redesign Foundations v1 or introduce a new policy language
without implementation evidence. The existing line DSL remains supported as a
reference authoring format.

**Acceptance:** policy bundles validate deterministically; incompatible versions
fail closed; compatible bundles round-trip; policy fingerprints are stable; a
policy diff identifies semantic changes; rollback to an older version is
explicit and auditable.

### M23 — Cryptographic workload and actor identity

Replace free-form actor identity at the trust boundary with authenticated
identity, trust domains, identity-to-role mapping, credential expiry, rotation,
and verified delegation provenance.

SPIFFE/SPIRE is the preferred integration direction; cryptography should not be
implemented from scratch.

**Boundary:** No multi-tenant identity platform or custom certificate authority
in this milestone. Build a provider-neutral identity interface and one tested
reference provider.

**Acceptance:** unauthenticated, expired, wrong-domain, and impersonated actors
are rejected; valid identities map deterministically to roles; authority proofs
carry verified identity references; rotation and restart tests pass.

### M24 — Service API and production SDK

Expose the engine through a typed HTTP or gRPC decision service and a Python
client SDK. Add authentication middleware, idempotency keys, timeouts, retries,
async approval continuation, and one reference runtime adapter.

**Boundary:** No dashboard, hosted SaaS, or broad vendor-specific agent
framework. Keep the core engine usable as a library.

**Acceptance:** the service handles allow, block, escalate, timeout, retry,
duplicate-request, and approval-resume paths; schemas are versioned; the SDK
has contract tests; no tool operation runs without an allow decision. Transport
timeouts are explicitly retry-safe only when the original idempotency key is
reused; crash durability remains M25 scope.

### M25 — Transactional durable storage

Add a production persistence backend, initially PostgreSQL or an equivalent
single-region transactional store. Persist policy state, grants, approvals,
decision events, idempotency records, execution claims, and sequence numbers
with optimistic concurrency, backups, retention, encryption boundaries, and
recovery tests.

**Boundary:** Do not build multi-region consensus or distributed deployment yet.
Prove the single-region consistency model first.

**Acceptance:** concurrent updates cannot lose or duplicate approvals; crash
recovery preserves state and audit ordering; backups restore successfully;
retention and encryption behavior are documented; recovery targets are measured.
The M25 reference adapter must remain explicit about single-region scope and
the unresolved external-operation outcome after a process crash.

### M26 — Observability and decision telemetry

**Status: complete.** The reference service now emits versioned, redacted
decision, approval, execution, replay, expiry, and recovery events with stable
correlation and decision identifiers. Local in-memory and JSONL sinks provide
queryable output without making telemetry a prerequisite for enforcement.

Adopt OpenTelemetry conventions for traces, metrics, logs, and events. Every
governed action receives a correlation ID, decision ID, policy version, actor
identity, approval reference, execution outcome, latency, and failure reason.

**Boundary:** Never emit raw secrets or unrestricted tool parameters. Telemetry
must be redacted by default.

**Acceptance:** a single tool call can be followed end-to-end; dashboards or
query examples show decision latency, blocks, escalations, approvals, failures,
and recovery events; telemetry schemas are documented and tested.

### M27 — Policy lifecycle and controlled rollout

**Status: complete at the reference-library boundary.** The lifecycle manager
now provides auditable draft, validation, simulation, quorum approval, canary,
promotion, rollback, ownership, and expiry transitions. The lifecycle manager
is process-local; durable service integration is provided by the opt-in adapter
described below.

Implement the operational policy workflow:

```text
Author -> validate -> simulate -> review -> approve -> deploy -> monitor -> rollback
```

Add dry runs, historical-trace simulation, semantic policy diffs, canary rollout,
environment promotion, rollback, policy ownership, expiry dates, and two-person
approval for production policy changes.

**Acceptance:** a policy can move from draft to production through an auditable
workflow; a canary can be rolled back; changed decisions are visible before
deployment; production policy changes require the configured quorum.

## Phase 5 — Assurance and security evidence

**Suggested duration:** 4–6 weeks.

- M28: property-based, fuzz, mutation, clock-skew, and crash-injection testing
- M29: expanded benchmark with realistic traces and external adapters
- M30: threat model and red-team suite covering replay, identity substitution,
  policy downgrade, approval collusion, confused deputy, and recovery failures
- M31: independent security review
- M32: reproducibility package, dataset documentation, and research release

### M28 — Adversarial assurance and fault injection

**Status: complete at the bounded reference-library boundary.** Seeded property
traces, malformed-input fuzzing, selected mutation checks, clock/expiry
boundaries, and SQLite crash injection produce machine-readable evidence under
the CI runtime budget. This does not claim exhaustive fuzzing or formal
verification.

The goal is evidence that the system is safe under adversarial conditions, not
just evidence that the happy path works.

### M29 — Expanded benchmark with realistic traces and external adapters

**Status: complete at the reference-library boundary.** M29 adds a versioned
14-scenario, 19-step operational corpus covering deployment, rollback, secrets,
incident response, infrastructure changes, identity failure, delegation expiry,
replay, and uncertain external outcomes. Two dependency-free adapters model
distinct webhook and message-queue contracts. Both reproduce the labels exactly
and prove that no blocked or escalated action crosses the execution probe.

**Boundary:** The adapters are contract test doubles, not vendor integrations or
production performance claims. The corpus is intentionally small, labels remain
hand-auditable, and external uncertain outcomes still require reconciliation.

### M30 — Threat model and deterministic red-team suite

**Status: complete at the bounded reference-library boundary.** M30 defines an
explicit attack matrix and runs seven deterministic cases covering replay,
identity substitution, policy downgrade and bundle tampering, stale approval
reuse, approval collusion, confused-deputy capability crossing, and restart
recovery after an uncertain external outcome. Every case requires fail-closed
behavior and verifies that blocked or unsafe work does not reach the execution
probe.

Secure quorum approvals require distinct provider-verified identity references,
including after snapshot restore. The suite uses local test identities and the
single-region SQLite reference adapter; it does not claim exhaustive fuzzing,
formal verification, vendor integration, exactly-once arbitrary side effects,
or production readiness.

### M31 — Independent security review

**Status: open.** This milestone needs a reviewer outside the project. The
M23 and M30 threat models, the M28 and M30 evidence reports, and the M32
reproducibility package are the intended review inputs. Gate B (no production
readiness claim before an independent review) remains closed until it is done.

### M32 — Reproducibility package and dataset documentation

**Status: complete at the reference-library boundary.** `python -m
evaluation.reproduce --check` regenerates every published report from the
committed code and data and verifies it against `reports/MANIFEST.json`, which
pins input file digests and canonical report digests. Machine-dependent timing
fields are declared volatile and excluded. A datasheet documents both
GovernanceBench corpora, their labeling protocol, intended uses, and known
gaps. See [`reproducibility.md`](reproducibility.md) and
[`datasheet-governancebench.md`](datasheet-governancebench.md).

**Boundary:** The package proves that committed evidence matches committed code
and data; it does not independently validate labels or sign artifacts. The M31
independent review remains open.

## M24/M25 follow-up — Durable service integration

**Status: complete at the reference-library boundary.** The opt-in
`DurableGovernanceService` now connects the M24 service contract to the M25
transactional repository. Decision idempotency, approval snapshots, vote and
resume replay, and external-operation execution claims survive restart and
coordinate across SQLite-backed workers. A handler failure after an execution
claim is recorded as `operation_uncertain`; arbitrary external side effects are
not falsely advertised as exactly once.

**Boundary:** This remains a single-region reference adapter. It does not
implement multi-region consensus, credential storage, hosted control-plane
operations, or automatic reconciliation of an external system.

## Phase 6 — One narrow production pilot

Start with production deployment governance for autonomous DevOps agents. This
vertical has clear tool calls, understandable approval roles, reversible actions,
and strong audit requirements.

Pilot requirements:

- one real runtime or agent integration
- one tool gateway
- one approval channel
- one durable backend
- one operator-facing audit view
- 30–60 days of trace data
- documented false positives, blocked actions, approvals, and incidents

Proposed pilot targets:

- 100% of governed actions produce a decision record
- no unauthorized execution in adversarial tests
- no approval replay after restart
- p95 end-to-end decision latency below 100 ms
- recovery target such as RTO below 5 minutes
- successful policy rollback demonstration

These are targets to validate, not current project results.

## Phase 7 — Professional open-source release

After the pilot and security review:

- publish signed GitHub and PyPI releases
- generate SBOMs and build provenance
- add `CODEOWNERS`, dependency automation, coverage, linting, typing, and
  dependency auditing
- enforce branch protection for administrators
- require signed releases and, where practical, signed commits
- publish a threat model, operator runbook, data-retention policy, and API
  stability/deprecation policy
- define the path from v0.3 to v0.4 and eventually v1.0

## Decision gates

### Gate A — Production kernel

Do not start a pilot until identity, service boundary, durable storage, and
observability work together in one end-to-end deployment.

### Gate B — Independent assurance

Do not claim production readiness until red-team tests, recovery tests, and an
independent review show no unresolved critical bypass.

### Gate C — Pilot evidence

Do not broaden scope until one narrow workflow meets measured reliability,
latency, auditability, and operator-acceptance targets.

## Explicit non-goals

- General-purpose autonomous-agent orchestration
- Model training or fine-tuning
- Multi-tenant SaaS before a single-tenant pilot is proven
- Multi-region consensus before single-region durability is proven
- Custom cryptography or identity infrastructure
- A large UI before the service and audit APIs stabilize
- Changing Foundations v1 merely to accommodate implementation convenience

## Immediate next action

Phase 5's buildable work is done. The remaining Phase 5 item is the M31
independent security review, which needs an external reviewer; every report
it would examine can be regenerated with `python -m evaluation.reproduce
--check`. In parallel, the next production step is preparing the Phase 6
narrow pilot: a real tool gateway, encrypted durable storage, an
operator-facing audit view, and an operator-owned reconciliation process.

The operator audit and reconciliation CLI (`python -m governance operator`)
covers the audit view and the reconciliation process at the reference-library
boundary: it verifies audit integrity, lists and filters events, classifies
execution claims, and records one immutable operator finding per uncertain
claim. It does not yet read an external system, and the durable service does
not yet write its decision events to the SQLite audit table, so the pilot still
needs that wiring before "100% of governed actions produce a decision record"
can be measured from the store.
