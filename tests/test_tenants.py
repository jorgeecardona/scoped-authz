from enum import StrEnum

from scoped_authz import Decision, Membership, Policy, Principal, Scope


class Role(StrEnum):
    OWNER = "owner"


class Cap(StrEnum):
    READ = "read"


POLICY = Policy({Role.OWNER: frozenset(Cap)})
TENANT_A = Scope("tenant", "a")
TENANT_B = Scope("tenant", "b")


def _alice(*held: Scope) -> Principal:
    return Principal("alice", frozenset(Membership("alice", s, Role.OWNER) for s in held), None)


def test_a_tenant_in_the_project_id_keeps_tenants_apart() -> None:
    """SA-11: with the tenant in the id, a role on one tenant's "web" stops at that tenant."""
    web_a = Scope("project", "a/web", parent=TENANT_A)
    web_b = Scope("project", "b/web", parent=TENANT_B)
    alice = _alice(web_a)
    assert POLICY.decide(alice, Cap.READ, web_a) is Decision.ALLOWED
    assert POLICY.decide(alice, Cap.READ, web_b) is Decision.OUT_OF_SCOPE


def test_a_role_on_the_tenant_reaches_only_its_own_projects() -> None:
    """A role on the tenant itself never crosses tenants, even when project ids repeat."""
    web_a = Scope("project", "web", parent=TENANT_A)
    web_b = Scope("project", "web", parent=TENANT_B)
    alice = _alice(TENANT_A)
    assert POLICY.decide(alice, Cap.READ, web_a) is Decision.ALLOWED
    assert POLICY.decide(alice, Cap.READ, web_b) is Decision.OUT_OF_SCOPE
