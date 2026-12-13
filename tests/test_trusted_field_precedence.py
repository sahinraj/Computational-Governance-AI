"""Caller-supplied params must never override trusted actor or context fields.

Regression for a pre-M31 finding: constraint predicates looked up the field
name in the action's params before the trusted actor and context, so a tool
call could satisfy a constraint such as ``actor.authority_level >= 5`` by
sending ``{"actor.authority_level": 9}`` as a parameter.
"""

from __future__ import annotations

import pytest

from governance import (
    Action,
    Actor,
    Capability,
    Context,
    DecisionRequest,
    GovernanceService,
    IdentityVerifier,
    Interceptor,
    InterceptorMode,
    RuntimeAdapter,
    SignedTestIdentityProvider,
    compile_policy,
    parse_laws,
)
from governance.rule import Result

TRUST_DOMAIN = "prod.example"

# (constraint, trusted actor, trusted context, spoofed params)
SPOOF_CASES = [
    ("actor.authority_level >= 5", Actor("a", 1), Context(), {"actor.authority_level": 9}),
    ('actor.class != "intern"', Actor("a", 5, cls="intern"), Context(), {"actor.class": "engineer"}),
    ('actor.cls != "intern"', Actor("a", 5, cls="intern"), Context(), {"actor.cls": "engineer"}),
    ('actor.id == "admin"', Actor("a", 5), Context(), {"actor.id": "admin"}),
    ("budget_used <= 100", Actor("a", 5), Context(budget_used=500), {"budget_used": 0}),
    ("context.budget_used <= 100", Actor("a", 5), Context(budget_used=500), {"context.budget_used": 0}),
    ("now <= 10", Actor("a", 5), Context(now=50), {"now": 1}),
    ("context.now <= 10", Actor("a", 5), Context(now=50), {"context.now": 1}),
    ("prior_approvals_count >= 2", Actor("a", 5), Context(), {"prior_approvals_count": 2}),
    ("context.prior_approvals_count >= 2", Actor("a", 5), Context(), {"context.prior_approvals_count": 2}),
]


@pytest.mark.parametrize("constraint,actor,context,params", SPOOF_CASES)
def test_params_cannot_override_trusted_fields(constraint, actor, context, params):
    rule = parse_laws(f"LAW-1\n  capability: payment.send\n  constraint: {constraint}\n")[0]
    clean = Action(actor, Capability("payment.send"), {})
    spoofed = Action(actor, Capability("payment.send"), params)
    assert rule.evaluate(clean, context) is Result.VIOLATED
    assert rule.evaluate(spoofed, context) is Result.VIOLATED


def test_ordinary_params_still_drive_constraints():
    rule = parse_laws("LAW-1\n  capability: payment.send\n  constraint: amount <= 100\n")[0]
    actor = Actor("a", 5)
    assert rule.evaluate(Action(actor, Capability("payment.send"), {"amount": 50}), Context()) is Result.SATISFIED
    assert rule.evaluate(Action(actor, Capability("payment.send"), {"amount": 150}), Context()) is Result.VIOLATED


def test_service_blocks_authority_spoofed_through_params():
    provider = SignedTestIdentityProvider(
        {"key-v1": b"trusted-field-test-secret"},
        trust_domain=TRUST_DOMAIN,
        issuer="fixture-issuer",
    )
    verifier = IdentityVerifier(provider, trust_domain=TRUST_DOMAIN, role_mapping={})
    policy = compile_policy(
        "LAW-STRICT\n"
        "  capability: payment.send\n"
        "  constraint: actor.authority_level >= 5\n"
        "  on_violation: block\n"
    )
    calls = []
    service = GovernanceService(
        RuntimeAdapter(Interceptor(policy, mode=InterceptorMode.ENFORCE), identity_verifier=verifier),
        actor_registry={"agent-1": Actor("agent-1", 1)},
        handlers={"payment.send": lambda params: calls.append(dict(params)) or "sent"},
        clock=lambda: 100.0,
    )
    request = DecisionRequest(
        actor=Actor("agent-1", 1),
        capability="payment.send",
        params={"amount": 10, "actor.authority_level": 9},
        idempotency_key="spoofed-param-authority",
        credential=provider.issue("agent-1", [], now=100.0, ttl=60, key_id="key-v1"),
    )
    response = service.handle("POST", "/v1/decisions", request.to_dict())
    assert response.status == 200
    assert response.body["decision"]["kind"] == "Block"
    assert calls == []
