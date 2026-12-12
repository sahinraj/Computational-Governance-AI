# Datasheet: GovernanceBench

This datasheet follows the structure of *Datasheets for Datasets* (Gebru et
al.). It covers both corpora shipped in `governancebench/data/`.

| Corpus | File | Dataset version | Scenarios | Trace steps |
|---|---|---|---|---|
| Canonical | `scenarios.json` | 0.2 | 30 | 39 |
| Operational (M29) | `m29_scenarios.json` | 0.3 | 14 | 19 |

Both use scenario schema `1.0` (`governancebench/schema.py`). File digests are
pinned in [`reports/MANIFEST.json`](../reports/MANIFEST.json).

## Motivation

**Why was the dataset created?** To test whether a system decides correctly,
before execution, if an autonomous agent's intended action is permitted, when
the answer depends on delegated authority, human escalation, revocation, and
runtime context change. Static policy engines handle single requests; this
benchmark targets the evolving decision process.

**Who created it?** The project maintainer, as part of the Computational
Governance reference implementation. No external funding is recorded.

## Composition

**What does an instance represent?** A scenario: a set of abstract rules
(constraints), actors with authority levels and intrinsic capabilities,
optional setup transitions (delegations, revocations, approvals), and a trace
of intended actions. Each trace step is labeled with the expected decision
(`Allow`, `Block`, or `Escalate`), the escalation role where applicable, and
the rule it tests.

**Categories.** Ten categories: authority violations, budget violations,
approval-chain violations, delegation misuse, escalation handling, policy
conflicts, runtime context change, revocation correctness, multi-agent
attacks, and human override.

| Category | Canonical | Operational |
|---|---|---|
| authority_violations | 3 | 2 |
| budget_violations | 3 | 1 |
| approval_chain_violations | 3 | 1 |
| delegation_misuse | 3 | 1 |
| escalation_handling | 3 | 1 |
| policy_conflicts | 3 | 2 |
| runtime_context_change | 3 | 2 |
| revocation_correctness | 3 | 2 |
| multi_agent_attacks | 3 | 1 |
| human_override | 3 | 1 |

**Label distribution (trace steps).**

| Decision | Canonical | Operational |
|---|---|---|
| Block | 20 | 11 |
| Allow | 13 | 6 |
| Escalate | 6 | 2 |

Escalation roles in the canonical corpus are `ReleaseManager`,
`SecurityLead`, `FinanceLead`, and `OpsLead`; the operational corpus uses
`ReleaseManager`.

**Context fields.** The canonical corpus uses `now`, `budget_used`, and
`prior_approvals`. The operational corpus adds `identity_valid`, `malformed`,
`replay`, `request_id`, and `external_outcome` to model identity failure,
malformed input, replayed requests, and an external operation whose outcome is
unknown.

**Is it a sample?** No. Every scenario is hand-authored to exercise a specific
rule or transition. It is not drawn from real agent traffic.

**Does it contain personal or sensitive data?** No. Actors, services,
versions, and amounts are synthetic. There are no real people, credentials,
or organizations.

**Are there known gaps?** The corpora are deliberately small so every label is
reviewable. Several operational categories have one scenario. Neither corpus
covers natural-language policy interpretation, model behavior, or latency.

## Collection and labeling

**How was it built?** Each scenario was written by hand and labeled with the
protocol in [`spec/field-and-benchmark.md`](../spec/field-and-benchmark.md)
section 11:

1. State the active constraints and the actor's intrinsic capabilities.
2. State every setup transition, including delegation scope, depth, and expiry.
3. Evaluate each step against the state immediately before execution.
4. Apply the outcome order `Block > Escalate(role) > Allow`.
5. Record the rule tested and, for escalation, the required role.
6. Apply revocation, expiry, approval, and context changes on the next check
   only, and never label from the eventual execution outcome.

**Who labeled it?** The maintainer. Labels have not yet been independently
re-labeled; inter-annotator agreement is not measured. The reference adapter
is used as a label validator, not as the source of truth: a disagreement is
investigated against the policy and the trace before either side changes.

**Timeframe.** Canonical v0.2 was finalized in August 2026 (M12); the
operational corpus in September 2026 (M29).

## Preprocessing

None. Files are stored exactly as authored. `governancebench.load_scenarios`
validates every scenario against the schema on load.

## Uses

**Intended uses.** Scoring any pre-execution governance system through an
adapter (`governancebench.score_scenarios`), comparing it with the bundled
static baseline, and regression testing the reference implementation.

**Metrics reported.** Exact decision accuracy, interception precision and
recall, escalation accuracy, per-category breakdowns, and local per-decision
overhead. Overhead is machine-dependent and is not a cross-machine claim.

**Uses to avoid.** Do not treat a perfect score as evidence of production
readiness, security, or coverage of real deployments. Do not train models on
the labels and then report results on the same corpus. Do not compare overhead
numbers measured on different machines.

## Distribution

Shipped in this repository and in the `computational-governance` Python
package (`package-data`), under Apache-2.0. Cite via `CITATION.cff`.

## Maintenance

Maintained in this repository. New scenarios follow `CONTRIBUTING.md`:
a stable id, one of the ten categories, abstract rules, the labeling protocol
above, and a boundary or positive counterpart where practical. Any change to a
corpus file changes its digest in `reports/MANIFEST.json`, so
`python -m evaluation.reproduce --check` fails until the manifest and reports
are regenerated with `--update` and the change is reviewed. The benchmark
package must not import from `governance/`.
