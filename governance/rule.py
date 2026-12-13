"""Rule (the model-level object; 'Law' is its concrete-syntax keyword).

M3 semantics core: evaluate a single rule against an action + context.
A rule binds a capability to a predicate over actor, params, and context,
plus a violation disposition (Foundations Sec. 1, 6).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum

from .model import Action, Actor, Capability, Context, Disposition


class Applicability(str, Enum):
    APPLIES = "applies"
    NOT_APPLICABLE = "not_applicable"


class Result(str, Enum):
    """Outcome of evaluating one applicable rule."""
    SATISFIED = "satisfied"
    VIOLATED = "violated"
    NOT_APPLICABLE = "not_applicable"


@dataclass(frozen=True)
class PredicateSpec:
    """The declarative shape of a parser-created comparison predicate.

    Keeping this small piece of AST metadata beside the callable lets M4/M5
    prove simple inheritance relationships without inspecting function code.
    """

    field_name: str
    operator: str
    threshold: int | float | str


@dataclass(frozen=True)
class ApprovalRequirement:
    """A distinct-reviewer quorum attached to one rule."""

    roles: tuple[str, ...]
    threshold: int

    def __post_init__(self):
        if not self.roles or any(not role for role in self.roles):
            raise ValueError("approval quorum requires named roles")
        if len(set(self.roles)) != len(self.roles):
            raise ValueError("approval quorum roles must be distinct")
        if self.threshold < 1 or self.threshold > len(self.roles):
            raise ValueError("approval quorum threshold must be within role count")

    @property
    def label(self) -> str:
        return f"quorum({self.threshold}/{len(self.roles)})"


@dataclass(frozen=True)
class Rule:
    """One governance rule.

    Fields mirror Foundations Sec. 5 law shape:
      id, capability, min_authority, predicate, requires_approval, disposition.
    predicate is a callable (actor, params, context) -> bool. The parser (M2)
    builds these from declarative source; here we just evaluate them.
    """
    id: str
    capability: Capability
    min_authority: int = 0
    disposition: Disposition = Disposition.BLOCK
    requires_approval: str | None = None
    approval_requirement: ApprovalRequirement | None = None
    # predicate returns True when the action is PERMITTED by this rule's condition.
    predicate: Callable[[Actor, dict, Context], bool] | None = None
    # forbidden_classes: actor classes that may never exercise this capability.
    forbidden_classes: frozenset = field(default_factory=frozenset)
    predicate_spec: PredicateSpec | None = None
    parent_id: str | None = None

    def applies_to(self, action: Action) -> Applicability:
        if action.capability.is_descendant_of(self.capability):
            return Applicability.APPLIES
        return Applicability.NOT_APPLICABLE

    def evaluate(self, action: Action, context: Context) -> Result:
        """Single-rule semantics: satisfies / violates / not-applicable.

        Deterministic in (action, context) only. No side effects, no
        dependence on execution outcome (GA5, T6).
        """
        if self.applies_to(action) is Applicability.NOT_APPLICABLE:
            return Result.NOT_APPLICABLE

        # Authority check.
        if action.actor.authority_level < self.min_authority:
            return Result.VIOLATED

        # Class restriction.
        if action.actor.cls in self.forbidden_classes:
            return Result.VIOLATED

        # Predicate over params/context (e.g. amount <= 100).
        if self.predicate is not None:
            if not self.predicate(action.actor, action.params, context):
                return Result.VIOLATED

        # Approval is a rule condition, but the disposition determines whether
        # missing approval blocks immediately or escalates to the named role.
        if self.approval_requirement:
            approved = sum(
                role in context.prior_approvals for role in self.approval_requirement.roles
            )
            if approved < self.approval_requirement.threshold:
                return Result.VIOLATED
        elif self.requires_approval and self.requires_approval not in context.prior_approvals:
            return Result.VIOLATED

        return Result.SATISFIED

    def semantic_signature(self) -> tuple:
        """Return the condition portion of a rule, excluding disposition."""
        predicate = self.predicate_spec
        predicate_key = None if predicate is None else (
            predicate.field_name, predicate.operator, predicate.threshold
        )
        return (
            self.capability.name,
            self.min_authority,
            predicate_key,
            tuple(sorted(self.forbidden_classes)),
            self.requires_approval,
            None if self.approval_requirement is None else (
                self.approval_requirement.roles, self.approval_requirement.threshold
            ),
        )
