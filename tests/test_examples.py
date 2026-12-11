"""One worked example per product role model. Run: pytest -q."""

from enum import StrEnum

from scoped_authz import Decision, Grant, Membership, Policy, Principal, Scope


# ---- crm: one level (tenant), four roles -------------------------------------------------------
class CrmRole(StrEnum):
    OWNER = "owner"
    ROASTER = "roaster"
    STAFF = "staff"
    DELIVERY = "delivery"


class CrmCap(StrEnum):
    PRICES_WRITE = "prices:write"
    INTEGRATIONS_MANAGE = "integrations:manage"
    ROASTS_WRITE = "roasts:write"
    ORDERS_READ = "orders:read"


CRM = Policy(
    {
        CrmRole.OWNER: frozenset(CrmCap),
        CrmRole.ROASTER: frozenset({CrmCap.ROASTS_WRITE, CrmCap.ORDERS_READ}),
        CrmRole.STAFF: frozenset({CrmCap.ORDERS_READ}),
        CrmRole.DELIVERY: frozenset({CrmCap.ORDERS_READ}),
    }
)


def test_crm() -> None:
    t1 = Scope("tenant", "t1")
    owner = Principal("u1", frozenset({Membership("u1", t1, "owner")}), None)
    staff = Principal("u2", frozenset({Membership("u2", t1, "staff")}), None)
    assert CRM.allowed(owner, CrmCap.PRICES_WRITE, t1)
    assert not CRM.allowed(staff, CrmCap.PRICES_WRITE, t1)
    # unknown role: a member who may do nothing (403), never a pass and never a crash
    odd = Principal("u3", frozenset({Membership("u3", t1, "intern")}), None)
    assert CRM.decide(odd, CrmCap.ORDERS_READ, t1) is Decision.MISSING_CAPABILITY
    # another tenant: not a member there
    assert CRM.decide(owner, CrmCap.PRICES_WRITE, Scope("tenant", "t2")) is Decision.OUT_OF_SCOPE


# ---- accounting: one level (company), five roles, permission sets built by subtraction ---------
class CompanyRole(StrEnum):
    OWNER = "owner"
    ADMIN = "admin"
    ACCOUNTANT = "accountant"
    AUDITOR = "auditor"
    CLIENT = "client"


class Perm(StrEnum):
    JOURNAL_READ = "journal:read"
    JOURNAL_POST = "journal:post"
    COMPANY_MEMBERS = "company:members"
    COMPANY_SETTINGS = "company:settings"


_ALL = frozenset(Perm)
ACCOUNTING = Policy(
    {
        CompanyRole.OWNER: _ALL,
        CompanyRole.ADMIN: _ALL - {Perm.COMPANY_SETTINGS},
        CompanyRole.ACCOUNTANT: _ALL - {Perm.COMPANY_SETTINGS, Perm.COMPANY_MEMBERS},
        CompanyRole.AUDITOR: frozenset({Perm.JOURNAL_READ}),
        CompanyRole.CLIENT: frozenset({Perm.JOURNAL_READ}),
    }
)


def test_accounting() -> None:
    c = Scope("company", "42")
    acct = Principal("u1", frozenset({Membership("u1", c, "accountant")}), None)
    assert ACCOUNTING.allowed(acct, Perm.JOURNAL_POST, c)
    assert not ACCOUNTING.allowed(acct, Perm.COMPANY_MEMBERS, c)


# ---- paas: org > project > environment > resource, humans and tokens ---------------------------
class OrgRole(StrEnum):  # not "admin" for the operator: the operator is outside this library
    OWNER = "owner"
    ADMIN = "admin"
    DEVELOPER = "developer"
    VIEWER = "viewer"


class Cap(StrEnum):
    READ = "read"
    READ_LOGS = "read_logs"
    READ_SECRET = "read_secret"  # noqa: S105
    DATABASE_RESTART = "database:restart"
    MANAGE_MEMBERS = "manage_members"


_VIEW = frozenset({Cap.READ, Cap.READ_LOGS})
_DEV = _VIEW | {Cap.DATABASE_RESTART}
_ADM = _DEV | {Cap.READ_SECRET, Cap.MANAGE_MEMBERS}
PAAS = Policy(
    {
        OrgRole.OWNER: frozenset(Cap),
        OrgRole.ADMIN: _ADM,
        OrgRole.DEVELOPER: _DEV,
        OrgRole.VIEWER: _VIEW,
    }
)

org = Scope("org", "o1")
proj = Scope("project", "p1", parent=org)
prod = Scope("environment", "p1/prod", parent=proj)
db = Scope("database", "db7", parent=prod)
other_proj = Scope("project", "p2", parent=org)


def test_paas_role_at_ancestor_applies_below() -> None:
    dev = Principal("u1", frozenset({Membership("u1", org, "developer")}), None)
    assert PAAS.allowed(dev, Cap.DATABASE_RESTART, db)  # org role reaches one database
    assert PAAS.decide(dev, Cap.READ_SECRET, db) is Decision.MISSING_CAPABILITY


def test_paas_role_held_lower_down() -> None:
    # viewer in the org, developer on project p1 only (roles are added, never removed, going down)
    u = Principal(
        "u1",
        frozenset({Membership("u1", org, "viewer"), Membership("u1", proj, "developer")}),
        None,
    )
    assert PAAS.allowed(u, Cap.DATABASE_RESTART, db)
    assert not PAAS.allowed(u, Cap.DATABASE_RESTART, Scope("database", "x", parent=other_proj))
    # a role held lower does not reach up
    assert PAAS.decide(u, Cap.DATABASE_RESTART, org) is Decision.MISSING_CAPABILITY


def test_paas_token_only_narrows() -> None:
    owner_ms = frozenset({Membership("u1", org, "viewer")})
    token = Principal(
        "u1",
        owner_ms,
        grants=frozenset(
            {
                Grant(
                    prod,
                    frozenset({Cap.READ, Cap.READ_LOGS, Cap.DATABASE_RESTART, Cap.READ_SECRET}),
                )
            }
        ),
    )
    assert PAAS.allowed(token, Cap.READ_LOGS, db)  # pinned env, a database below it
    assert not PAAS.allowed(token, Cap.DATABASE_RESTART, db)  # grant has it, role does not
    assert not PAAS.allowed(token, Cap.READ_SECRET, db)  # token never adds
    staging = Scope("environment", "p1/staging", parent=proj)
    assert PAAS.decide(token, Cap.READ, staging) is Decision.OUT_OF_SCOPE
    assert (
        PAAS.decide(token, Cap.READ, org) is Decision.OUT_OF_SCOPE
    )  # grant below does not reach up


def test_paas_pinned_to_nothing_is_deny_all() -> None:
    # paas today treats an empty grant set as "unpinned" (fail-open); here empty means nothing
    owner = frozenset({Membership("u1", org, "owner")})
    assert PAAS.allowed(Principal("u1", owner, grants=None), Cap.READ, db)
    assert (
        PAAS.decide(Principal("u1", owner, grants=frozenset()), Cap.READ, db)
        is Decision.OUT_OF_SCOPE
    )


def test_paas_org_pinned_token() -> None:
    owner = frozenset({Membership("u1", org, "owner")})
    tok = Principal("u1", owner, grants=frozenset({Grant(org, frozenset(Cap))}))
    assert PAAS.allowed(tok, Cap.DATABASE_RESTART, db)
    assert (
        PAAS.decide(
            tok,
            Cap.READ,
            Scope("database", "z", parent=Scope("project", "q", parent=Scope("org", "o2"))),
        )
        is Decision.OUT_OF_SCOPE
    )


def test_environment_ids_are_unique_per_kind() -> None:
    # the bug Fable found: two environments both named "prod" under different projects
    tok = Principal(
        "u1",
        frozenset({Membership("u1", org, "owner")}),
        grants=frozenset({Grant(prod, frozenset({Cap.READ}))}),
    )
    other_prod = Scope("environment", "p2/prod", parent=other_proj)
    assert PAAS.decide(tok, Cap.READ, other_prod) is Decision.OUT_OF_SCOPE


def test_capabilities_at_returns_enum_members() -> None:
    tok = Principal(
        "u1",
        frozenset({Membership("u1", org, "owner")}),
        grants=frozenset({Grant(prod, frozenset({"read"}))}),
    )
    assert all(isinstance(c, Cap) for c in PAAS.capabilities_at(tok, prod))


def test_membership_of_another_subject_is_refused() -> None:
    import pytest

    with pytest.raises(ValueError, match="subject"):
        Principal("u1", frozenset({Membership("u2", org, "owner")}), None)
    with pytest.raises(TypeError):
        Scope("company", 42)  # type: ignore[arg-type]
