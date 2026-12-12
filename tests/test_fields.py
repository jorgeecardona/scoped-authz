"""Field visibility by capability (SA-10) and reduced forms as capabilities of their own (SA-12)."""

from __future__ import annotations

from enum import StrEnum

from scoped_authz import Grant, Membership, Policy, Principal, Scope
from scoped_authz.fields import FieldPolicy, FieldRule, Level


class Role(StrEnum):
    OWNER = "owner"
    COORDINATOR = "coordinator"
    VIEWER = "viewer"


class Cap(StrEnum):
    READ_EVENT = "read_event"
    READ_NOTES = "read_notes"
    READ_BIRTHDATE = "read_birthdate"
    READ_BIRTHDATE_MONTH = "read_birthdate_month"


POLICY = Policy(
    {
        Role.OWNER: frozenset(Cap),
        Role.COORDINATOR: frozenset({Cap.READ_EVENT, Cap.READ_NOTES, Cap.READ_BIRTHDATE_MONTH}),
        Role.VIEWER: frozenset({Cap.READ_EVENT}),
    }
)
FIELDS = FieldPolicy(
    {
        "person": {
            "name": FieldRule(Cap.READ_EVENT),
            "notes": FieldRule(Cap.READ_NOTES),
            "birthdate": FieldRule(Cap.READ_BIRTHDATE, reduced=Cap.READ_BIRTHDATE_MONTH),
        }
    }
)
ORG = Scope("org", "o1")


def levels_for(role: Role, scope: Scope = ORG) -> dict[str, Level]:
    who = Principal("u", frozenset({Membership("u", ORG, role)}), grants=None)
    return FIELDS.levels(POLICY.capabilities_at(who, scope), "person")


def test_each_role_sees_its_own_fields() -> None:
    assert levels_for(Role.OWNER) == {
        "name": Level.FULL,
        "notes": Level.FULL,
        "birthdate": Level.FULL,
    }
    assert levels_for(Role.COORDINATOR) == {
        "name": Level.FULL,
        "notes": Level.FULL,
        "birthdate": Level.REDUCED,
    }
    assert levels_for(Role.VIEWER) == {
        "name": Level.FULL,
        "notes": Level.HIDDEN,
        "birthdate": Level.HIDDEN,
    }


def test_a_field_or_record_with_no_rule_is_hidden() -> None:
    assert FIELDS.level(frozenset(Cap), "person", "salary") is Level.HIDDEN
    assert FIELDS.level(frozenset(Cap), "invoice", "total") is Level.HIDDEN
    assert FIELDS.levels(frozenset(Cap), "invoice") == {}


def test_full_wins_over_reduced() -> None:
    both = frozenset({Cap.READ_BIRTHDATE, Cap.READ_BIRTHDATE_MONTH})
    assert FIELDS.level(both, "person", "birthdate") is Level.FULL


def test_a_token_pinned_to_the_reduced_form_sees_it_reduced() -> None:

    owner_token = Principal(
        "u",
        frozenset({Membership("u", ORG, Role.OWNER)}),
        frozenset({Grant(ORG, frozenset({Cap.READ_EVENT, Cap.READ_BIRTHDATE_MONTH}))}),
    )
    caps = POLICY.capabilities_at(owner_token, ORG)
    assert FIELDS.level(caps, "person", "birthdate") is Level.REDUCED
    assert FIELDS.level(caps, "person", "notes") is Level.HIDDEN


def test_every_capability_a_rule_names_is_held_by_some_role() -> None:
    assert FIELDS.capabilities() <= POLICY.capabilities
