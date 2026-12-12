from enum import StrEnum

from scoped_authz import Decision, Membership, Policy, Principal, Scope


class Role(StrEnum):
    OWNER = "owner"


class Cap(StrEnum):
    READ = "read"


POLICY = Policy({Role.OWNER: frozenset(Cap)})
SCOPE = Scope("org", "o1")


def test_deny_by_default() -> None:
    nobody = Principal("u1", frozenset(), grants=None)
    assert POLICY.decide(nobody, Cap.READ, SCOPE) is Decision.OUT_OF_SCOPE
    unknown = Principal("u1", frozenset({Membership("u1", SCOPE, "intern")}), grants=None)
    assert POLICY.decide(unknown, Cap.READ, SCOPE) is Decision.MISSING_CAPABILITY
    assert not POLICY.allowed(unknown, Cap.READ, SCOPE)


class Roles(StrEnum):
    OWNER = "owner"
    VIEWER = "viewer"
    NONE = "none"


class Caps(StrEnum):
    A = "a"
    B = "b"


def test_policy_lists_roles_and_capabilities() -> None:
    policy = Policy(
        {
            Roles.OWNER: frozenset({Caps.A, Caps.B}),
            Roles.VIEWER: frozenset({Caps.A}),
            Roles.NONE: frozenset[Caps](),
        }
    )
    assert policy.roles == {"owner", "viewer", "none"}
    assert policy.capabilities == {Caps.A, Caps.B}
    assert policy.roles_with(Caps.A) == {"owner", "viewer"}
    assert policy.roles_with(Caps.B) == {"owner"}
    empty = Policy({Roles.OWNER: frozenset[Caps]()})
    assert empty.roles_with(Caps.A) == frozenset[str]()
