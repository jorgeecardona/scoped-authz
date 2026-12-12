from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from enum import StrEnum

from sqlalchemy import Boolean, Integer, String, Uuid
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from scoped_authz import Decision, Grant, Policy, Scope
from scoped_authz.sqlalchemy import MembershipMap, load_principal


class Base(DeclarativeBase):
    pass


class CrmMembership(Base):  # crm: UUID ids, one level
    __tablename__ = "crm_memberships"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid)
    role: Mapped[str] = mapped_column(String)


class CompanyMembership(Base):  # accounting: int ids and a soft-delete flag
    __tablename__ = "company_memberships"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(Integer)
    company_id: Mapped[int] = mapped_column(Integer)
    role: Mapped[str] = mapped_column(String)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)


class OrgMember(Base):  # paas: the column default is a role no matrix knows
    __tablename__ = "org_members"
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    role: Mapped[str] = mapped_column(String, default="member")


CRM = MembershipMap(CrmMembership.user_id, CrmMembership.tenant_id, CrmMembership.role, "tenant")
ACCOUNTING = MembershipMap(
    CompanyMembership.user_id,
    CompanyMembership.company_id,
    CompanyMembership.role,
    "company",
    where=CompanyMembership.is_active.is_(True),
)
PAAS = MembershipMap(OrgMember.user_id, OrgMember.org_id, OrgMember.role, "org")


class Cap(StrEnum):
    READ = "read"
    WRITE = "write"


class Role(StrEnum):
    OWNER = "owner"
    VIEWER = "viewer"


POLICY = Policy({Role.OWNER: frozenset(Cap), Role.VIEWER: frozenset({Cap.READ})})


def with_session(test: Callable[[AsyncSession], Awaitable[None]]) -> Callable[[], None]:
    """Run an async test against a fresh in-memory SQLite database."""

    def run() -> None:
        async def main() -> None:
            engine = create_async_engine("sqlite+aiosqlite://")
            async with engine.begin() as connection:
                await connection.run_sync(Base.metadata.create_all)
            async with async_sessionmaker(engine, expire_on_commit=False)() as db:
                await test(db)
            await engine.dispose()

        asyncio.run(main())

    run.__name__ = test.__name__
    return run


@with_session
async def test_crm_uuid_ids_become_strings(session: AsyncSession) -> None:
    user, t1, t2 = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    session.add_all(
        [
            CrmMembership(user_id=user, tenant_id=t1, role="owner"),
            CrmMembership(user_id=user, tenant_id=t2, role="viewer"),
            CrmMembership(user_id=uuid.uuid4(), tenant_id=t1, role="owner"),
        ]
    )
    await session.commit()
    principal = await load_principal(session, CRM, user)
    assert principal.subject == str(user)
    assert {(m.scope, m.role) for m in principal.memberships} == {
        (Scope("tenant", str(t1)), "owner"),
        (Scope("tenant", str(t2)), "viewer"),
    }
    assert principal.grants is None
    assert POLICY.allowed(principal, Cap.WRITE, Scope("tenant", str(t1)))
    assert not POLICY.allowed(principal, Cap.WRITE, Scope("tenant", str(t2)))


@with_session
async def test_where_filters_soft_deleted_rows(session: AsyncSession) -> None:
    session.add_all(
        [
            CompanyMembership(user_id=1, company_id=10, role="owner", is_active=True),
            CompanyMembership(user_id=1, company_id=11, role="owner", is_active=False),
        ]
    )
    await session.commit()
    principal = await load_principal(session, ACCOUNTING, 1)
    assert {m.scope for m in principal.memberships} == {Scope("company", "10")}
    assert POLICY.decide(principal, Cap.READ, Scope("company", "11")) is Decision.OUT_OF_SCOPE


@with_session
async def test_one_scope_only_through_where(session: AsyncSession) -> None:
    user, t1, t2 = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    session.add_all(
        [
            CrmMembership(user_id=user, tenant_id=t1, role="owner"),
            CrmMembership(user_id=user, tenant_id=t2, role="owner"),
        ]
    )
    await session.commit()
    one = MembershipMap(
        CrmMembership.user_id,
        CrmMembership.tenant_id,
        CrmMembership.role,
        "tenant",
        where=CrmMembership.tenant_id == t1,
    )
    principal = await load_principal(session, one, user)
    assert {m.scope for m in principal.memberships} == {Scope("tenant", str(t1))}


@with_session
async def test_a_role_outside_the_matrix_is_403_not_a_crash(session: AsyncSession) -> None:
    user, org = uuid.uuid4(), uuid.uuid4()
    session.add(OrgMember(org_id=org, user_id=user))  # role takes the column default "member"
    await session.commit()
    principal = await load_principal(session, PAAS, user)
    assert {m.role for m in principal.memberships} == {"member"}
    scope = Scope("org", str(org))
    assert POLICY.decide(principal, Cap.READ, scope) is Decision.MISSING_CAPABILITY


@with_session
async def test_a_user_with_no_rows_is_deny_all(session: AsyncSession) -> None:
    principal = await load_principal(session, CRM, uuid.uuid4())
    assert principal.memberships == frozenset()
    scope = Scope("tenant", "t")
    assert POLICY.decide(principal, Cap.READ, scope) is Decision.OUT_OF_SCOPE


@with_session
async def test_grants_pass_through_unchanged(session: AsyncSession) -> None:
    user, org = uuid.uuid4(), uuid.uuid4()
    session.add(OrgMember(org_id=org, user_id=user, role="owner"))
    await session.commit()
    pinned = frozenset({Grant(Scope("org", str(org)), frozenset({"read"}))})
    token = await load_principal(session, PAAS, user, grants=pinned)
    assert token.grants == pinned
    scope = Scope("org", str(org))
    assert POLICY.allowed(token, Cap.READ, scope)
    assert not POLICY.allowed(token, Cap.WRITE, scope)  # the token only narrows
    nothing = await load_principal(session, PAAS, user, grants=frozenset())
    assert not POLICY.allowed(nothing, Cap.READ, scope)  # an empty set grants nothing
