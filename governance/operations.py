"""Operator audit and reconciliation tools for the durable SQLite store.

These helpers work directly on a :class:`SQLiteGovernanceStore` file, so an
operator can inspect and reconcile a deployment without starting the service
or loading a policy. Read commands never change governance state. The only
write is :func:`reconcile_claim`, which records an operator finding for one
execution claim and is a dry run unless ``apply`` is set.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import time
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .audit import AUDIT_EVENT_VERSION, DecisionEvent
from .model import DecisionKind
from .storage import (
    M25_SCHEMA_VERSION,
    RECONCILIATION_KIND,
    ConcurrencyError,
    ExecutionClaimRecord,
    SQLiteGovernanceStore,
    StoreError,
    reconciliation_key,
)

OPERATOR_REPORT_VERSION = "1.0"
RECONCILIATION_FINDING_VERSION = "1.0"
DEFAULT_STALE_AFTER_SECONDS = 300.0
VERDICTS = ("succeeded", "failed", "unknown")
_PAGE_SIZE = 1000


class OperatorError(ValueError):
    """Raised when an operator command is refused or cannot run safely."""


def open_existing_store(path: str | Path) -> SQLiteGovernanceStore:
    """Open a store that already exists, without creating or migrating one.

    ``SQLiteGovernanceStore`` creates a schema on first open. An operator
    pointing at the wrong file must get an error instead of a fresh, empty
    store that would make every check pass.
    """
    location = Path(path)
    if not location.is_file():
        raise OperatorError(f"durable store does not exist: {location}")
    try:
        probe = sqlite3.connect(f"{location.resolve().as_uri()}?mode=ro", uri=True)
        try:
            row = probe.execute(
                "SELECT value FROM schema_meta WHERE key='schema_version'"
            ).fetchone()
        finally:
            probe.close()
    except sqlite3.Error as exc:
        raise OperatorError(f"not a governance store: {location}: {exc}") from exc
    if row is None:
        raise OperatorError(f"governance store has no schema version: {location}")
    if row[0] != M25_SCHEMA_VERSION:
        raise OperatorError(
            f"unsupported durable schema {row[0]!r}; expected {M25_SCHEMA_VERSION!r}"
        )
    try:
        return SQLiteGovernanceStore(location)
    except StoreError as exc:
        raise OperatorError(str(exc)) from exc


# --------------------------------------------------------------------------
# Audit verification


@dataclass
class AuditVerification:
    """Result of an integrity pass over the durable audit table."""

    events: int = 0
    first_sequence: int | None = None
    last_sequence: int | None = None
    high_water_sequence: int = 0
    gaps: list[tuple[int, int]] = field(default_factory=list)
    corrupt: list[dict[str, Any]] = field(default_factory=list)
    unsupported_versions: list[dict[str, Any]] = field(default_factory=list)
    clock_regressions: list[dict[str, Any]] = field(default_factory=list)
    unauthorized_executions: list[dict[str, Any]] = field(default_factory=list)
    shadow_executions: int = 0
    purged_through: int | None = None

    @property
    def tail_truncated(self) -> bool:
        """True when rows above the last retained sequence were deleted.

        Rows removed by ``purge_audit`` are recorded and do not count, so a
        store whose events have all expired through retention is not flagged.
        """
        retained = max(self.last_sequence or 0, self.purged_through or 0)
        return self.high_water_sequence > retained

    @property
    def ok(self) -> bool:
        return not (
            self.gaps
            or self.corrupt
            or self.unsupported_versions
            or self.clock_regressions
            or self.unauthorized_executions
            or self.tail_truncated
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "report_version": OPERATOR_REPORT_VERSION,
            "ok": self.ok,
            "events": self.events,
            "first_sequence": self.first_sequence,
            "last_sequence": self.last_sequence,
            "high_water_sequence": self.high_water_sequence,
            "tail_truncated": self.tail_truncated,
            "purged_through": self.purged_through,
            "gaps": [{"after": after, "next": nxt} for after, nxt in self.gaps],
            "corrupt": self.corrupt,
            "unsupported_versions": self.unsupported_versions,
            "clock_regressions": self.clock_regressions,
            "unauthorized_executions": self.unauthorized_executions,
            "shadow_executions": self.shadow_executions,
        }


def verify_audit(store: SQLiteGovernanceStore) -> AuditVerification:
    """Check the audit table for gaps, corruption, and unsafe executions.

    ``purge_audit`` removes only a contiguous prefix and records the highest
    sequence it removed, so every sequence at or below that marker was
    present and expired. Missing rows at or below it are retention; any
    other hole, or a missing tail,
    means rows were deleted outside the retention path. Stores purged before
    the marker existed have no marker, so a missing prefix is tolerated for
    them. All reads happen in one snapshot, so a concurrent purge cannot
    produce a false gap. An enforce-mode event that executed without an
    ``Allow`` outcome is reported as an unauthorized execution. Shadow-mode executions are counted but are not violations,
    because shadow mode executes by design.
    """
    with store.read_snapshot():
        result = AuditVerification(
            high_water_sequence=store.audit_sequence_high_water(),
            purged_through=store.audit_purged_through(),
        )
        retained_from = (result.purged_through or 0) + 1
        previous_sequence: int | None = None
        previous_created: float | None = None
        after = 0
        while True:
            rows = store.load_audit_rows(after_sequence=after, limit=_PAGE_SIZE)
            if not rows:
                break
            for row in rows:
                result.events += 1
                if result.first_sequence is None:
                    result.first_sequence = row.sequence
                    if result.purged_through is not None and row.sequence > retained_from:
                        # Rows above the retention marker are missing at the start.
                        result.gaps.append((result.purged_through, row.sequence))
                if (
                    previous_sequence is not None
                    and row.sequence != previous_sequence + 1
                    and row.sequence - 1 >= retained_from
                ):
                    result.gaps.append((previous_sequence, row.sequence))
                if previous_created is not None and row.created_at < previous_created:
                    result.clock_regressions.append({
                        "sequence": row.sequence,
                        "created_at": row.created_at,
                        "previous_created_at": previous_created,
                    })
                previous_sequence = row.sequence
                previous_created = row.created_at
                _check_audit_row(result, row.sequence, row.event_id, row.payload)
            after = rows[-1].sequence
        result.last_sequence = previous_sequence
    return result


def _check_audit_row(
    result: AuditVerification, sequence: int, event_id: str, payload: str
) -> None:
    try:
        value = json.loads(payload)
        if not isinstance(value, dict):
            raise ValueError("audit payload is not an object")
        event = DecisionEvent.from_dict(value)
    except (TypeError, ValueError) as exc:
        result.corrupt.append({"sequence": sequence, "event_id": event_id, "error": str(exc)})
        return
    if event.event_id != event_id:
        result.corrupt.append({
            "sequence": sequence,
            "event_id": event_id,
            "error": f"payload event_id {event.event_id!r} does not match row",
        })
        return
    if event.event_version != AUDIT_EVENT_VERSION:
        result.unsupported_versions.append({
            "sequence": sequence,
            "event_id": event_id,
            "event_version": event.event_version,
        })
    if event.executed is True:
        if event.mode == "shadow":
            result.shadow_executions += 1
        elif event.outcome != DecisionKind.ALLOW.value:
            result.unauthorized_executions.append({
                "sequence": sequence,
                "event_id": event_id,
                "actor_id": event.actor_id,
                "capability": event.capability,
                "decision": event.decision,
                "outcome": event.outcome,
                "mode": event.mode,
            })


# --------------------------------------------------------------------------
# Audit listing and summary


@dataclass(frozen=True)
class AuditFilter:
    """Optional filters for listing audit events."""

    after_sequence: int = 0
    limit: int = 100
    actor_id: str | None = None
    capability: str | None = None
    decision: str | None = None
    since: float | None = None
    until: float | None = None

    def matches(self, event: DecisionEvent, created_at: float) -> bool:
        if self.actor_id is not None and event.actor_id != self.actor_id:
            return False
        if self.capability is not None and event.capability != self.capability:
            return False
        if self.decision is not None and event.decision != self.decision:
            return False
        if self.since is not None and created_at < self.since:
            return False
        return self.until is None or created_at < self.until


def list_audit(store: SQLiteGovernanceStore, query: AuditFilter) -> list[dict[str, Any]]:
    """Return matching audit events in sequence order, up to ``query.limit``."""
    if query.limit < 1:
        raise OperatorError("--limit must be positive")
    if query.after_sequence < 0:
        raise OperatorError("--after must not be negative")
    matches: list[dict[str, Any]] = []
    after = query.after_sequence
    while len(matches) < query.limit:
        try:
            page = store.load_audit(after_sequence=after, limit=_PAGE_SIZE)
        except StoreError as exc:
            raise OperatorError(f"{exc}; run 'operator audit-verify' to locate it") from exc
        if not page:
            break
        for stored in page:
            if query.matches(stored.event, stored.created_at):
                matches.append({
                    "sequence": stored.sequence,
                    "created_at": stored.created_at,
                    "event": stored.event.to_dict(),
                })
                if len(matches) >= query.limit:
                    break
        after = page[-1].sequence
    return matches


def store_summary(store: SQLiteGovernanceStore, *, now: float) -> dict[str, Any]:
    """Return counts an operator checks first: audit, claims, and reservations."""
    decisions: Counter[str] = Counter()
    outcomes: Counter[str] = Counter()
    modes: Counter[str] = Counter()
    capabilities: Counter[str] = Counter()
    first: float | None = None
    last: float | None = None
    events = 0
    after = 0
    while True:
        try:
            page = store.load_audit(after_sequence=after, limit=_PAGE_SIZE)
        except StoreError as exc:
            raise OperatorError(f"{exc}; run 'operator audit-verify' to locate it") from exc
        if not page:
            break
        for stored in page:
            events += 1
            decisions[stored.event.decision] += 1
            outcomes[str(stored.event.outcome)] += 1
            modes[stored.event.mode] += 1
            capabilities[stored.event.capability] += 1
            first = stored.created_at if first is None else min(first, stored.created_at)
            last = stored.created_at if last is None else max(last, stored.created_at)
        after = page[-1].sequence
    claims = Counter(claim.status for claim in store.list_execution_claims())
    reservations = Counter(record.status for record in store.list_idempotency_records())
    executions = execution_report(store, now=now)
    return {
        "report_version": OPERATOR_REPORT_VERSION,
        "store": str(store.path),
        "schema_version": store.schema_version(),
        "audit": {
            "events": events,
            "latest_sequence": store.latest_audit_sequence(),
            "first_created_at": first,
            "last_created_at": last,
            "decisions": dict(sorted(decisions.items())),
            "outcomes": dict(sorted(outcomes.items())),
            "modes": dict(sorted(modes.items())),
            "capabilities": dict(sorted(capabilities.items())),
        },
        "execution_claims": dict(sorted(claims.items())),
        "request_reservations": dict(sorted(reservations.items())),
        "reconciliation": executions["summary"],
    }


# --------------------------------------------------------------------------
# Execution claims and reconciliation


def _linked_request_scope(scope: str) -> str | None:
    """Map a decision execution scope to its request reservation scope.

    The durable service keys decision claims by the request idempotency key,
    so their reservation can be shown alongside. Approval claims are keyed by
    approval request id and have no single matching reservation.
    """
    suffix = ":execution:decision"
    if scope.endswith(suffix):
        return scope[: -len(suffix)] + ":requests:decisions"
    return None


def _claim_state(
    claim: ExecutionClaimRecord,
    finding: dict[str, Any] | None,
    *,
    now: float,
    stale_after: float,
) -> str:
    if finding is not None:
        return "reconciled"
    if claim.status == "claimed":
        return "needs_reconciliation" if now - claim.created_at >= stale_after else "in_flight"
    if claim.status == "unknown":
        return "needs_reconciliation"
    return claim.status


def execution_report(
    store: SQLiteGovernanceStore,
    *,
    now: float,
    stale_after: float = DEFAULT_STALE_AFTER_SECONDS,
    states: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Classify every execution claim by what an operator must do about it.

    ``in_flight``: claimed recently; a worker may still own it.
    ``needs_reconciliation``: claimed longer than ``stale_after``, or marked
    ``unknown`` after a handler failure, with no operator finding yet.
    ``reconciled``: an operator finding is recorded.
    ``succeeded`` / ``failed``: a worker committed the outcome.
    """
    if stale_after < 0:
        raise OperatorError("--stale-after must not be negative")
    findings = {record.key: record.payload for record in store.list_state(RECONCILIATION_KIND)}
    reservations = {
        (record.scope, record.key): record for record in store.list_idempotency_records()
    }
    entries: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    for claim in store.list_execution_claims():
        finding = findings.get(reconciliation_key(claim.scope, claim.key))
        state = _claim_state(claim, finding, now=now, stale_after=stale_after)
        counts[state] += 1
        if states and state not in states:
            continue
        request_scope = _linked_request_scope(claim.scope)
        reservation = (
            None if request_scope is None else reservations.get((request_scope, claim.key))
        )
        entries.append({
            "state": state,
            "scope": claim.scope,
            "key": claim.key,
            "claim_id": claim.claim_id,
            "status": claim.status,
            "age_seconds": max(0.0, now - claim.created_at),
            "created_at": claim.created_at,
            "completed_at": claim.completed_at,
            "outcome": claim.outcome,
            "request_reservation": None if reservation is None else {
                "scope": reservation.scope,
                "status": reservation.status,
                "response_status": reservation.response_status,
            },
            "finding": finding,
        })
    return {
        "report_version": OPERATOR_REPORT_VERSION,
        "now": now,
        "stale_after_seconds": stale_after,
        "summary": {
            state: counts.get(state, 0)
            for state in (
                "in_flight", "needs_reconciliation", "reconciled", "succeeded", "failed",
            )
        },
        "claims": entries,
    }


def reconcile_claim(
    store: SQLiteGovernanceStore,
    *,
    scope: str,
    key: str,
    verdict: str,
    operator_id: str,
    reason: str,
    evidence: Sequence[str] = (),
    now: float,
    min_age: float = DEFAULT_STALE_AFTER_SECONDS,
    apply: bool = False,
) -> dict[str, Any]:
    """Record an operator's finding for one execution claim.

    The operator must check the external system first: the store cannot know
    whether an arbitrary side effect happened before a worker stopped. The
    verdict says what that check found. A ``claimed`` row takes the verdict
    as its terminal status; an ``unknown`` row keeps its status and gains the
    finding. Worker-committed outcomes are never changed, and each claim
    accepts one finding. The request reservation is left as it is, so a
    client retry with the same key still fails closed with
    ``operation_uncertain`` and cannot run the operation a second time.
    """
    if verdict not in VERDICTS:
        raise OperatorError(f"verdict must be one of {', '.join(VERDICTS)}")
    if not operator_id.strip():
        raise OperatorError("--operator is required")
    if not reason.strip():
        raise OperatorError("--reason is required")
    if min_age < 0:
        raise OperatorError("--min-age must not be negative")
    claim = next(
        (
            item
            for item in store.list_execution_claims()
            if item.scope == scope and item.key == key
        ),
        None,
    )
    if claim is None:
        raise OperatorError(f"unknown execution claim {scope}/{key}")
    existing = [
        record
        for record in store.list_state(RECONCILIATION_KIND)
        if record.key == reconciliation_key(scope, key)
    ]
    if existing:
        raise OperatorError(f"execution claim {scope}/{key} is already reconciled")
    if claim.status in {"succeeded", "failed"}:
        raise OperatorError(
            f"execution claim {scope}/{key} already has a worker outcome {claim.status!r}"
        )
    age = now - claim.created_at
    if claim.status == "claimed" and age < min_age:
        raise OperatorError(
            f"execution claim {scope}/{key} is {age:.0f}s old; a worker may still own it "
            f"(minimum {min_age:.0f}s, see --min-age)"
        )
    finding = {
        "finding_version": RECONCILIATION_FINDING_VERSION,
        "scope": scope,
        "key": key,
        "claim_id": claim.claim_id,
        "claim_status_before": claim.status,
        "verdict": verdict,
        "operator_id": operator_id,
        "reason": reason,
        "evidence": list(evidence),
        "reconciled_at": now,
    }
    status_after = verdict if claim.status == "claimed" else claim.status
    plan = {
        "report_version": OPERATOR_REPORT_VERSION,
        "applied": False,
        "claim_status_before": claim.status,
        "claim_status_after": status_after,
        "finding": finding,
    }
    if not apply:
        return plan
    try:
        updated, _record = store.record_reconciliation(
            scope, key, claim_id=claim.claim_id, status=verdict, finding=finding
        )
    except ConcurrencyError as exc:
        raise OperatorError(f"reconciliation refused: {exc}") from exc
    except StoreError as exc:
        raise OperatorError(f"reconciliation failed: {exc}") from exc
    plan["applied"] = True
    plan["claim_status_after"] = updated.status
    return plan


def list_findings(store: SQLiteGovernanceStore) -> list[dict[str, Any]]:
    """Return every recorded reconciliation finding in time order."""
    findings = [record.payload for record in store.list_state(RECONCILIATION_KIND)]
    return sorted(
        findings,
        key=lambda item: (float(item.get("reconciled_at", 0.0)), str(item.get("key", ""))),
    )


# --------------------------------------------------------------------------
# Command line


def add_operator_parser(subparsers: Any) -> None:
    """Register ``operator`` and its subcommands on the main CLI."""
    operator = subparsers.add_parser(
        "operator",
        help="audit and reconcile a durable SQLite governance store",
        description=(
            "Inspect a durable governance store and record reconciliation "
            "findings. Only 'reconcile --apply' writes to the store."
        ),
    )
    commands = operator.add_subparsers(dest="operator_command", required=True)

    def with_store(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
        parser.add_argument("--store", type=Path, required=True, help="SQLite store path")
        return parser

    def with_now(parser: argparse.ArgumentParser) -> None:
        parser.add_argument(
            "--now", type=float, help="evaluation time in epoch seconds (default: now)"
        )

    summary = with_store(commands.add_parser(
        "summary", help="counts for audit events, execution claims, and reservations"
    ))
    with_now(summary)

    with_store(commands.add_parser(
        "audit-verify",
        help="check audit sequence continuity, payloads, and unsafe executions",
    ))

    audit_list = with_store(commands.add_parser("audit-list", help="list audit events"))
    audit_list.add_argument("--after", type=int, default=0, help="start after this sequence")
    audit_list.add_argument("--limit", type=int, default=100)
    audit_list.add_argument("--actor-id")
    audit_list.add_argument("--capability")
    audit_list.add_argument("--decision", choices=[kind.value for kind in DecisionKind])
    audit_list.add_argument("--since", type=float, help="created_at lower bound, inclusive")
    audit_list.add_argument("--until", type=float, help="created_at upper bound, exclusive")
    audit_list.add_argument("--format", choices=("json", "jsonl"), default="json")

    executions = with_store(commands.add_parser(
        "executions", help="classify execution claims and show what needs reconciliation"
    ))
    executions.add_argument(
        "--state",
        action="append",
        choices=("in_flight", "needs_reconciliation", "reconciled", "succeeded", "failed"),
        help="only show claims in this state; repeatable",
    )
    executions.add_argument(
        "--stale-after",
        type=float,
        default=DEFAULT_STALE_AFTER_SECONDS,
        help="seconds before an open claim needs reconciliation",
    )
    executions.add_argument(
        "--check",
        action="store_true",
        help="exit 1 when any claim needs reconciliation",
    )
    with_now(executions)

    reconcile = with_store(commands.add_parser(
        "reconcile",
        help="record an operator finding for one execution claim (dry run by default)",
    ))
    reconcile.add_argument("--scope", required=True)
    reconcile.add_argument("--key", required=True)
    reconcile.add_argument(
        "--verdict",
        required=True,
        choices=VERDICTS,
        help="what the check of the external system found",
    )
    reconcile.add_argument("--operator", required=True, help="who performed the check")
    reconcile.add_argument("--reason", required=True)
    reconcile.add_argument(
        "--evidence",
        action="append",
        default=[],
        help="ticket, log, or change reference; repeatable",
    )
    reconcile.add_argument(
        "--min-age",
        type=float,
        default=DEFAULT_STALE_AFTER_SECONDS,
        help="refuse open claims younger than this many seconds",
    )
    reconcile.add_argument("--apply", action="store_true", help="write the finding")
    with_now(reconcile)

    with_store(commands.add_parser("findings", help="list recorded reconciliation findings"))


def _print(value: Any) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def run_operator(args: argparse.Namespace) -> int:
    """Run one ``operator`` subcommand and return its exit code."""
    now = float(args.now) if getattr(args, "now", None) is not None else time.time()
    try:
        store = open_existing_store(args.store)
        try:
            return _dispatch(store, args, now)
        finally:
            store.close()
    except (OperatorError, StoreError) as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2


def _dispatch(store: SQLiteGovernanceStore, args: argparse.Namespace, now: float) -> int:
    command = args.operator_command
    if command == "summary":
        _print(store_summary(store, now=now))
        return 0
    if command == "audit-verify":
        verification = verify_audit(store)
        _print(verification.to_dict())
        return 0 if verification.ok else 1
    if command == "audit-list":
        events = list_audit(store, AuditFilter(
            after_sequence=args.after,
            limit=args.limit,
            actor_id=args.actor_id,
            capability=args.capability,
            decision=args.decision,
            since=args.since,
            until=args.until,
        ))
        if args.format == "jsonl":
            for item in events:
                print(json.dumps(item, sort_keys=True, separators=(",", ":")))
        else:
            _print({"report_version": OPERATOR_REPORT_VERSION, "events": events})
        return 0
    if command == "executions":
        report = execution_report(
            store, now=now, stale_after=args.stale_after, states=args.state
        )
        _print(report)
        if args.check and report["summary"]["needs_reconciliation"]:
            return 1
        return 0
    if command == "reconcile":
        _print(reconcile_claim(
            store,
            scope=args.scope,
            key=args.key,
            verdict=args.verdict,
            operator_id=args.operator,
            reason=args.reason,
            evidence=args.evidence,
            now=now,
            min_age=args.min_age,
            apply=args.apply,
        ))
        return 0
    if command == "findings":
        _print({"report_version": OPERATOR_REPORT_VERSION, "findings": list_findings(store)})
        return 0
    raise OperatorError(f"unknown operator command {command}")
