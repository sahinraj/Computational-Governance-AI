"""Tests for the operator audit and reconciliation CLI."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from governance import (
    Actor,
    DecisionRequest,
    DurableGovernanceService,
    IdentityVerifier,
    InProcessTransport,
    Interceptor,
    InterceptorMode,
    RuntimeAdapter,
    SignedTestIdentityProvider,
    SQLiteGovernanceStore,
    compile_policy,
    operations,
)
from governance.audit import DecisionEvent
from governance.cli import main
from governance.operations import (
    AuditFilter,
    OperatorError,
    execution_report,
    list_audit,
    open_existing_store,
    reconcile_claim,
    verify_audit,
)

DECISION_SCOPE = "service:execution:decision"
REQUEST_SCOPE = "service:requests:decisions"


def _event(
    event_id: str,
    *,
    decision: str = "Allow",
    outcome: str | None = None,
    executed: bool | None = True,
    mode: str = "enforce",
    actor_id: str = "agent-1",
    capability: str = "deploy.production",
) -> DecisionEvent:
    return DecisionEvent(
        event_id=event_id,
        trace_id="trace-1",
        policy_fingerprint="p" * 64,
        state_fingerprint="s" * 64,
        action_fingerprint="a" * 64,
        context_fingerprint="c" * 64,
        actor_id=actor_id,
        capability=capability,
        decision=decision,
        role="ReleaseManager" if decision == "Escalate" else None,
        reason="fixture",
        matched_rules=("LAW-1",),
        authority_source="intrinsic",
        authority_path=(actor_id,),
        mode=mode,
        executed=executed,
        outcome=outcome or decision,
    )


def _store(tmp_path: Path) -> tuple[Path, SQLiteGovernanceStore]:
    path = tmp_path / "governance.db"
    return path, SQLiteGovernanceStore(path)


def _run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, Any]:
    code = main(["operator", *argv])
    captured = capsys.readouterr()
    output = captured.out if captured.out else captured.err
    return code, json.loads(output)


def test_operator_refuses_missing_or_foreign_database(tmp_path: Path) -> None:
    with pytest.raises(OperatorError, match="does not exist"):
        open_existing_store(tmp_path / "missing.db")
    assert not (tmp_path / "missing.db").exists()

    foreign = tmp_path / "foreign.db"
    connection = sqlite3.connect(foreign)
    connection.execute("CREATE TABLE unrelated (id INTEGER)")
    connection.commit()
    connection.close()
    with pytest.raises(OperatorError, match="not a governance store"):
        open_existing_store(foreign)
    # The foreign database must not gain governance tables.
    connection = sqlite3.connect(foreign)
    tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master")}
    connection.close()
    assert tables == {"unrelated"}


def test_cli_reports_missing_store_as_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, body = _run(capsys, "summary", "--store", str(tmp_path / "nope.db"))
    assert code == 2
    assert "does not exist" in body["error"]


def test_audit_verify_passes_clean_log_and_tolerates_retention_prefix(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path, store = _store(tmp_path)
    for index in range(5):
        store.append_audit(_event(f"evt-{index}"), created_at=1000.0 + index)
    assert store.purge_audit(before=1002.0) == 2
    store.close()

    code, body = _run(capsys, "audit-verify", "--store", str(path))
    assert code == 0
    assert body["ok"] is True
    assert body["events"] == 3
    assert body["first_sequence"] == 3
    assert body["last_sequence"] == 5
    assert body["gaps"] == []


def test_audit_verify_accepts_full_retention_purge(tmp_path: Path) -> None:
    _path, store = _store(tmp_path)
    store.append_audit(_event("evt-0"), created_at=1.0)
    assert store.purge_audit(before=2.0) == 1
    result = verify_audit(store)
    assert result.events == 0
    assert result.purged_through == 1
    assert result.tail_truncated is False
    assert result.ok is True

    store.append_audit(_event("evt-1"), created_at=3.0)
    result = verify_audit(store)
    assert result.ok is True
    assert result.first_sequence == 2
    store.close()


def test_audit_verify_flags_rows_missing_above_retention_marker(tmp_path: Path) -> None:
    path, store = _store(tmp_path)
    for index in range(5):
        store.append_audit(_event(f"evt-{index}"), created_at=1000.0 + index)
    store.purge_audit(before=1001.0)
    store.close()
    connection = sqlite3.connect(path)
    connection.execute("DELETE FROM audit_events WHERE sequence=2")
    connection.commit()
    connection.close()

    with SQLiteGovernanceStore(path) as reopened:
        result = verify_audit(reopened)
    assert result.purged_through == 1
    assert result.gaps == [(1, 3)]
    assert result.ok is False


def test_retention_never_hides_an_earlier_deletion(tmp_path: Path) -> None:
    """A regressed clock must not let retention cover a deletion below it."""
    path, store = _store(tmp_path)
    for index, created in enumerate([100.0, 101.0, 1.0, 102.0]):
        store.append_audit(_event(f"evt-{index}"), created_at=created)
    store.close()
    connection = sqlite3.connect(path)
    connection.execute("DELETE FROM audit_events WHERE sequence=2")
    connection.commit()
    connection.close()

    with SQLiteGovernanceStore(path) as reopened:
        # Sequence 3 is old, but sits behind a newer row, so it is kept.
        assert reopened.purge_audit(before=2.0) == 0
        assert reopened.audit_purged_through() is None
        result = verify_audit(reopened)
    assert result.gaps == [(1, 3)]
    assert result.ok is False


def test_retention_stops_at_a_missing_sequence(tmp_path: Path) -> None:
    path, store = _store(tmp_path)
    for index in range(4):
        store.append_audit(_event(f"evt-{index}"), created_at=1.0 + index)
    store.close()
    connection = sqlite3.connect(path)
    connection.execute("DELETE FROM audit_events WHERE sequence=2")
    connection.commit()
    connection.close()

    with SQLiteGovernanceStore(path) as reopened:
        assert reopened.purge_audit(before=100.0) == 1
        assert reopened.audit_purged_through() == 1
        result = verify_audit(reopened)
    assert result.gaps == [(1, 3)]
    assert result.ok is False


def test_audit_verify_reads_one_snapshot_during_concurrent_purge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, store = _store(tmp_path)
    for index in range(4):
        store.append_audit(_event(f"evt-{index}"), created_at=1000.0 + index)
    monkeypatch.setattr(operations, "_PAGE_SIZE", 2)
    original = store.load_audit_rows
    purged: list[int] = []

    def load_then_purge(**kwargs: Any) -> Any:
        rows = original(**kwargs)
        if not purged:
            with SQLiteGovernanceStore(path) as writer:
                purged.append(writer.purge_audit(before=1003.0))
        return rows

    monkeypatch.setattr(store, "load_audit_rows", load_then_purge)
    result = verify_audit(store)
    assert purged == [3]
    assert result.events == 4
    assert result.gaps == []
    assert result.ok is True
    store.close()


def test_audit_verify_detects_deleted_rows_and_truncated_tail(tmp_path: Path) -> None:
    path, store = _store(tmp_path)
    for index in range(5):
        store.append_audit(_event(f"evt-{index}"), created_at=1000.0 + index)
    store.close()
    connection = sqlite3.connect(path)
    connection.execute("DELETE FROM audit_events WHERE sequence IN (3, 5)")
    connection.commit()
    connection.close()

    with SQLiteGovernanceStore(path) as reopened:
        result = verify_audit(reopened)
    assert result.ok is False
    assert result.gaps == [(2, 4)]
    assert result.tail_truncated is True
    assert result.high_water_sequence == 5


def test_audit_verify_detects_corruption_and_clock_regression(tmp_path: Path) -> None:
    path, store = _store(tmp_path)
    store.append_audit(_event("evt-0"), created_at=2000.0)
    store.append_audit(_event("evt-1"), created_at=1000.0)
    store.append_audit(_event("evt-2"), created_at=2001.0)
    store.close()
    connection = sqlite3.connect(path)
    connection.execute("UPDATE audit_events SET payload='{not json' WHERE sequence=3")
    connection.commit()
    connection.close()

    with SQLiteGovernanceStore(path) as reopened:
        result = verify_audit(reopened)
    assert [item["sequence"] for item in result.corrupt] == [3]
    assert [item["sequence"] for item in result.clock_regressions] == [2]
    assert result.ok is False


def test_audit_verify_flags_enforced_execution_without_allow(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path, store = _store(tmp_path)
    store.append_audit(_event("allowed"), created_at=1.0)
    store.append_audit(
        _event("blocked-not-run", decision="Block", executed=False), created_at=2.0
    )
    store.append_audit(
        _event("shadow-run", decision="Block", executed=True, mode="shadow"), created_at=3.0
    )
    store.append_audit(
        _event("escalated-run", decision="Escalate", outcome="Block", executed=True),
        created_at=4.0,
    )
    store.close()

    code, body = _run(capsys, "audit-verify", "--store", str(path))
    assert code == 1
    assert body["shadow_executions"] == 1
    assert [item["event_id"] for item in body["unauthorized_executions"]] == ["escalated-run"]


def test_audit_list_filters_and_jsonl(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path, store = _store(tmp_path)
    store.append_audit(_event("a", actor_id="agent-1"), created_at=10.0)
    store.append_audit(
        _event("b", actor_id="agent-2", decision="Block", executed=False), created_at=20.0
    )
    store.append_audit(_event("c", actor_id="agent-2"), created_at=30.0)

    assert [item["event"]["event_id"] for item in list_audit(
        store, AuditFilter(actor_id="agent-2")
    )] == ["b", "c"]
    assert [item["event"]["event_id"] for item in list_audit(
        store, AuditFilter(decision="Block")
    )] == ["b"]
    assert [item["event"]["event_id"] for item in list_audit(
        store, AuditFilter(since=15.0, until=30.0)
    )] == ["b"]
    assert [item["event"]["event_id"] for item in list_audit(
        store, AuditFilter(after_sequence=1, limit=1)
    )] == ["b"]
    store.close()

    assert main(["operator", "audit-list", "--store", str(path), "--format", "jsonl"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert [json.loads(line)["sequence"] for line in lines] == [1, 2, 3]


def test_execution_report_classifies_claims(tmp_path: Path) -> None:
    _path, store = _store(tmp_path)
    store.claim_execution(DECISION_SCOPE, "open", "claim-open")
    store.claim_execution(DECISION_SCOPE, "done", "claim-done")
    store.complete_execution(
        DECISION_SCOPE, "done", "claim-done", status="succeeded", outcome={"status": "ok"}
    )
    store.claim_execution(DECISION_SCOPE, "crashed", "claim-crashed")
    store.complete_execution(
        DECISION_SCOPE, "crashed", "claim-crashed", status="unknown", outcome={"reason": "x"}
    )
    store.begin_idempotency(REQUEST_SCOPE, "open", "hash")
    claims = {claim.key: claim for claim in store.list_execution_claims()}
    created = claims["open"].created_at

    fresh = execution_report(store, now=created + 10, stale_after=300)
    states = {item["key"]: item["state"] for item in fresh["claims"]}
    assert states == {"open": "in_flight", "done": "succeeded", "crashed": "needs_reconciliation"}
    open_entry = next(item for item in fresh["claims"] if item["key"] == "open")
    assert open_entry["request_reservation"]["status"] == "in_progress"

    stale = execution_report(
        store, now=created + 301, stale_after=300, states=["needs_reconciliation"]
    )
    assert sorted(item["key"] for item in stale["claims"]) == ["crashed", "open"]
    assert stale["summary"]["needs_reconciliation"] == 2
    store.close()


def test_reconcile_is_dry_run_until_applied_and_records_one_finding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path, store = _store(tmp_path)
    store.claim_execution(DECISION_SCOPE, "orphan", "claim-1")
    created = store.list_execution_claims()[0].created_at
    store.close()
    common = [
        "reconcile", "--store", str(path), "--scope", DECISION_SCOPE, "--key", "orphan",
        "--verdict", "failed", "--operator", "oncall-1",
        "--reason", "deploy log shows no rollout", "--evidence", "INC-42",
        "--now", str(created + 600),
    ]

    code, plan = _run(capsys, *common)
    assert code == 0
    assert plan["applied"] is False
    assert plan["claim_status_after"] == "failed"
    with SQLiteGovernanceStore(path) as check:
        assert check.load_execution(DECISION_SCOPE, "orphan").status == "claimed"

    code, applied = _run(capsys, *common, "--apply")
    assert code == 0
    assert applied["applied"] is True
    with SQLiteGovernanceStore(path) as check:
        claim = check.load_execution(DECISION_SCOPE, "orphan")
        assert claim.status == "failed"
        assert claim.outcome is not None
        assert claim.outcome["operator_id"] == "oncall-1"
        assert claim.outcome["evidence"] == ["INC-42"]

    code, again = _run(capsys, *common, "--apply")
    assert code == 2
    assert "already reconciled" in again["error"]

    code, findings = _run(capsys, "findings", "--store", str(path))
    assert code == 0
    assert [item["verdict"] for item in findings["findings"]] == ["failed"]

    code, report = _run(
        capsys, "executions", "--store", str(path), "--check", "--now", str(created + 600)
    )
    assert code == 0
    assert report["claims"][0]["state"] == "reconciled"


def test_reconcile_refuses_young_claims_and_worker_outcomes(tmp_path: Path) -> None:
    _path, store = _store(tmp_path)
    store.claim_execution(DECISION_SCOPE, "young", "claim-young")
    store.claim_execution(DECISION_SCOPE, "done", "claim-done")
    store.complete_execution(DECISION_SCOPE, "done", "claim-done", status="succeeded")
    created = store.list_execution_claims()[0].created_at
    base: dict[str, Any] = {
        "scope": DECISION_SCOPE,
        "verdict": "unknown",
        "operator_id": "oncall-1",
        "reason": "checked",
        "apply": True,
    }

    with pytest.raises(OperatorError, match="may still own it"):
        reconcile_claim(store, key="young", now=created + 5, min_age=300, **base)
    with pytest.raises(OperatorError, match="worker outcome"):
        reconcile_claim(store, key="done", now=created + 900, **base)
    with pytest.raises(OperatorError, match="unknown execution claim"):
        reconcile_claim(store, key="missing", now=created + 900, **base)
    with pytest.raises(OperatorError, match="--reason"):
        reconcile_claim(store, key="young", now=created + 900, **{**base, "reason": " "})
    assert store.load_execution(DECISION_SCOPE, "young").status == "claimed"
    assert store.load_execution(DECISION_SCOPE, "done").status == "succeeded"
    store.close()


def test_unknown_claim_keeps_status_and_gains_finding(tmp_path: Path) -> None:
    _path, store = _store(tmp_path)
    store.claim_execution(DECISION_SCOPE, "crashed", "claim-1")
    store.complete_execution(
        DECISION_SCOPE, "crashed", "claim-1", status="unknown", outcome={"reason": "raised"}
    )
    result = reconcile_claim(
        store,
        scope=DECISION_SCOPE,
        key="crashed",
        verdict="succeeded",
        operator_id="oncall-2",
        reason="payment visible in processor dashboard",
        now=0.0,
        min_age=0.0,
        apply=True,
    )
    assert result["claim_status_after"] == "unknown"
    claim = store.load_execution(DECISION_SCOPE, "crashed")
    assert claim.status == "unknown"
    assert claim.outcome == {"reason": "raised"}
    report = execution_report(store, now=0.0)
    assert report["claims"][0]["state"] == "reconciled"
    assert report["claims"][0]["finding"]["verdict"] == "succeeded"
    store.close()


def test_reconciled_request_still_fails_closed_on_retry(tmp_path: Path) -> None:
    """End to end: a crashed handler is reconciled, and a retry never re-runs it."""
    path = tmp_path / "service.db"
    provider = SignedTestIdentityProvider(
        {"key-v1": b"operator-test-secret"}, trust_domain="prod.example", issuer="fixture"
    )
    policy = compile_policy(
        "LAW-PAYMENT\n"
        "  capability: payment.send\n"
        "  constraint: amount <= 100\n"
        "  on_violation: block\n"
    )
    calls: list[dict[str, Any]] = []

    def failing_handler(params: dict[str, Any]) -> str:
        calls.append(dict(params))
        raise RuntimeError("connection reset after send")

    def service(store: SQLiteGovernanceStore) -> DurableGovernanceService:
        verifier = IdentityVerifier(
            provider, trust_domain="prod.example", role_mapping={"payments": "Payments"}
        )
        runtime = RuntimeAdapter(
            Interceptor(policy, mode=InterceptorMode.ENFORCE), identity_verifier=verifier
        )
        return DurableGovernanceService(
            runtime,
            repository=store,
            actor_registry={
                "agent-1": Actor("agent-1", 5, capabilities=frozenset({"payment.send"}))
            },
            handlers={"payment.send": failing_handler},
            clock=lambda: 100.0,
        )

    request = DecisionRequest(
        actor=Actor("agent-1", 5),
        capability="payment.send",
        params={"amount": 10},
        idempotency_key="pay-1",
        credential=provider.issue("agent-1", ["payments"], now=100.0, ttl=60, key_id="key-v1"),
    )
    first_store = SQLiteGovernanceStore(path)
    first = service(first_store)
    response = InProcessTransport(first).request("POST", "/v1/decisions", request.to_dict())
    assert response.body["error"]["code"] == "operation_uncertain"
    first_store.close()

    with open_existing_store(path) as store:
        report = execution_report(store, now=0.0, states=["needs_reconciliation"])
        assert [item["key"] for item in report["claims"]] == ["pay-1"]
        reconcile_claim(
            store,
            scope=report["claims"][0]["scope"],
            key="pay-1",
            verdict="succeeded",
            operator_id="oncall-1",
            reason="processor shows payment settled",
            now=0.0,
            min_age=0.0,
            apply=True,
        )

    second_store = SQLiteGovernanceStore(path)
    second = service(second_store)
    retry = InProcessTransport(second).request("POST", "/v1/decisions", request.to_dict())
    assert retry.body["error"]["code"] == "operation_uncertain"
    assert calls == [{"amount": 10}]
    second_store.close()


def test_summary_counts_everything(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path, store = _store(tmp_path)
    store.append_audit(_event("a"), created_at=10.0)
    store.append_audit(_event("b", decision="Block", executed=False), created_at=20.0)
    store.claim_execution(DECISION_SCOPE, "open", "claim-open")
    store.begin_idempotency(REQUEST_SCOPE, "open", "hash")
    created = store.list_execution_claims()[0].created_at
    store.close()

    code, body = _run(capsys, "summary", "--store", str(path), "--now", str(created + 1))
    assert code == 0
    assert body["schema_version"] == "1.0"
    assert body["audit"]["events"] == 2
    assert body["audit"]["decisions"] == {"Allow": 1, "Block": 1}
    assert body["execution_claims"] == {"claimed": 1}
    assert body["request_reservations"] == {"in_progress": 1}
    assert body["reconciliation"]["in_flight"] == 1
