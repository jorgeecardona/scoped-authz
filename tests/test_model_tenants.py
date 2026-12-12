"""Model check of tenant isolation (SA-11), run on the real ``Policy`` with musil.

The state is a set of projects and a set of memberships. Each project belongs to one tenant, and a
membership is held on a tenant or on a project. The invariant: ``Policy.decide`` answers ALLOWED
for a project only if the user holds a membership on that project or on its tenant.

How the product names a project in ``Scope`` is the variable. musil tries every order of the
actions and returns the shortest sequence that breaks the invariant.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from enum import StrEnum
from itertools import product

from musil import Action, Model, check

from scoped_authz import Decision, Membership, Policy, Principal, Scope

TENANTS = ("A", "B")
PROJECT_IDS = ("web", "api")  # both tenants may pick any of them
USER = "alice"


class Role(StrEnum):
    OWNER = "owner"


class Cap(StrEnum):
    READ = "read"


POLICY = Policy({Role.OWNER: frozenset(Cap)})

Project = tuple[str, str]  # (tenant, project id)
Held = tuple[str, str | None]  # (tenant, project id or None for the whole tenant)


@dataclass(frozen=True)
class World:
    projects: frozenset[Project] = frozenset()
    held: frozenset[Held] = frozenset()


# How a product turns (tenant, project id) into a Scope.
ScopeOf = Callable[[str, str], Scope]


def raw_id(tenant: str, project_id: str) -> Scope:
    """The project id as the row has it. Two tenants can both have ``"web"``."""
    return Scope("project", project_id, parent=Scope("tenant", tenant))


def tenant_in_id(tenant: str, project_id: str) -> Scope:
    """A convention: the tenant is part of the id."""
    return Scope("project", f"{tenant}/{project_id}", parent=Scope("tenant", tenant))


def principal(world: World, scope_of: ScopeOf) -> Principal:
    memberships: set[Membership] = set()
    for tenant, project_id in world.held:
        scope = Scope("tenant", tenant) if project_id is None else scope_of(tenant, project_id)
        memberships.add(Membership(USER, scope, Role.OWNER))
    return Principal(USER, frozenset(memberships), grants=None)


def leaks(world: World, scope_of: ScopeOf) -> bool:
    """True if the policy allows a project the user holds nowhere."""
    who = principal(world, scope_of)
    for tenant, project_id in world.projects:
        truth = (tenant, project_id) in world.held or (tenant, None) in world.held
        allowed = POLICY.decide(who, Cap.READ, scope_of(tenant, project_id)) is Decision.ALLOWED
        if allowed and not truth:
            return True
    return False


def model(scope_of: ScopeOf, *, ids_unique: bool = False) -> Model[World]:
    """Create projects, then hold roles, in any order."""

    def can_create(world: World, tenant: str, project_id: str) -> bool:
        if (tenant, project_id) in world.projects:
            return False
        # The documented contract: an id is unique within its kind across the product.
        return not (ids_unique and any(pid == project_id for _, pid in world.projects))

    actions: list[Action[World]] = []
    for tenant, project_id in product(TENANTS, PROJECT_IDS):
        actions.append(
            Action(
                f"create {tenant}/{project_id}",
                lambda w, t=tenant, p=project_id: can_create(w, t, p),
                lambda w, t=tenant, p=project_id: replace(w, projects=w.projects | {(t, p)}),
            )
        )
        actions.append(
            Action(
                f"hold {tenant}/{project_id}",
                lambda w, t=tenant, p=project_id: (t, p) in w.projects and (t, p) not in w.held,
                lambda w, t=tenant, p=project_id: replace(w, held=w.held | {(t, p)}),
            )
        )
    actions.extend(
        Action(
            f"hold tenant {tenant}",
            lambda w, t=tenant: (t, None) not in w.held,
            lambda w, t=tenant: replace(w, held=w.held | {(t, None)}),
        )
        for tenant in TENANTS
    )
    return Model(
        init=World(),
        actions=actions,
        invariants={"no-project-allowed-without-a-role": lambda w: not leaks(w, scope_of)},
        terminal=lambda _w: True,
    )


def test_a_raw_project_id_leaks_across_tenants() -> None:
    """With raw ids, tenant A's role on "web" also opens tenant B's "web" (SA-11)."""
    result = check(model(raw_id))
    assert not result.ok
    steps = [step.action for step in result.trace if step.action != "<init>"]
    # The shortest failing run has three actions: the same id in two tenants, and a role on one.
    assert sorted(steps) == ["create A/web", "create B/web", "hold A/web"]


def test_a_tenant_in_the_id_does_not_leak() -> None:
    assert check(model(tenant_in_id)).ok


def test_unique_ids_by_contract_do_not_leak() -> None:
    assert check(model(raw_id, ids_unique=True)).ok
