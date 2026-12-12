from enum import StrEnum

import pytest

from scoped_authz import Decision, Membership, Policy, Principal, Scope


def _projects() -> tuple[Scope, Scope]:
    """Two tenants that each have a project with the same id."""
    tenant_a = Scope("tenant", "a")
    tenant_b = Scope("tenant", "b")
    return Scope("project", "web", parent=tenant_a), Scope("project", "web", parent=tenant_b)


# Known gap (SA-11): Scope equality ignores ``parent``, so a membership on tenant A's "web" also
# matches tenant B's "web". strict=True: this test fails the run once the gap is fixed, as a
# reminder to remove the mark and add the proof to SA-11.
GAP = pytest.mark.xfail(strict=True, reason="SA-11: scope identity ignores the tenant")


class Role(StrEnum):
    OWNER = "owner"


class Cap(StrEnum):
    READ = "read"


POLICY = Policy({Role.OWNER: frozenset(Cap)})


@GAP
def test_same_project_id_in_two_tenants_is_out_of_scope() -> None:
    """SA-11: a role held on tenant A's project must not reach tenant B's project of that id."""
    web_a, web_b = _projects()
    alice = Principal("alice", frozenset({Membership("alice", web_a, Role.OWNER)}), grants=None)
    assert POLICY.decide(alice, Cap.READ, web_a) is Decision.ALLOWED
    assert POLICY.decide(alice, Cap.READ, web_b) is Decision.OUT_OF_SCOPE


@pytest.mark.parametrize("held", [pytest.param("tenant"), pytest.param("project", marks=GAP)])
def test_a_role_on_the_tenant_reaches_only_its_own_projects(held: str) -> None:
    """The role on a tenant still reaches that tenant's projects, and not the other tenant's."""
    web_a, web_b = _projects()
    assert web_a.parent is not None
    scope = web_a.parent if held == "tenant" else web_a
    alice = Principal("alice", frozenset({Membership("alice", scope, Role.OWNER)}), grants=None)
    assert POLICY.decide(alice, Cap.READ, web_a) is Decision.ALLOWED
    assert POLICY.decide(alice, Cap.READ, web_b) is Decision.OUT_OF_SCOPE
