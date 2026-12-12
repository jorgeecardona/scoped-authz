"""``load_principal`` and the row-level security recipe on a real PostgreSQL.

Skipped unless ``SCOPED_AUTHZ_PG_URL`` is set to a superuser URL, for example
``postgresql+psycopg://postgres:t@127.0.0.1:55432/postgres``. The test makes its own tables and an
``app`` role, and drops them at the end. Needs ``psycopg`` installed.
"""

from __future__ import annotations

import asyncio
import os
import uuid

import pytest
from sqlalchemy import String, Uuid, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from scoped_authz.sqlalchemy import MembershipMap, load_principal

URL = os.environ.get("SCOPED_AUTHZ_PG_URL")
pytestmark = pytest.mark.skipif(URL is None, reason="SCOPED_AUTHZ_PG_URL is not set")


class Base(DeclarativeBase):
    pass


class Member(Base):
    __tablename__ = "sa_pg_memberships"
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    role: Mapped[str] = mapped_column(String)


MAP = MembershipMap(Member.user_id, Member.tenant_id, Member.role, "tenant")
SET_TENANT = text("SELECT set_config('crm.current_tenant_id', :tenant, true)")
COUNT = text("SELECT count(*) FROM sa_pg_notes")
POLICY = (
    "CREATE POLICY t ON sa_pg_notes "
    "USING (tenant_id = nullif(current_setting('crm.current_tenant_id', true), '')::uuid)"
)


async def scenario(url: str) -> dict[str, object]:
    out: dict[str, object] = {}
    admin = create_async_engine(url)
    user, t1, t2 = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    try:
        async with admin.begin() as conn:
            await conn.execute(text("DROP TABLE IF EXISTS sa_pg_notes"))
            await conn.run_sync(Base.metadata.drop_all)
            await conn.run_sync(Base.metadata.create_all)
            await conn.execute(text("CREATE TABLE sa_pg_notes (id serial, tenant_id uuid)"))
            await conn.execute(text("DROP ROLE IF EXISTS sa_pg_app"))
            await conn.execute(text("CREATE ROLE sa_pg_app"))
            await conn.execute(text("GRANT ALL ON ALL TABLES IN SCHEMA public TO sa_pg_app"))
            await conn.execute(text("ALTER TABLE sa_pg_notes ENABLE ROW LEVEL SECURITY"))
            await conn.execute(text(POLICY))
            await conn.execute(
                text("INSERT INTO sa_pg_memberships VALUES (:u, :a, 'admin'), (:u, :b, 'viewer')"),
                {"u": user, "a": t1, "b": t2},
            )
            await conn.execute(
                text("INSERT INTO sa_pg_notes (tenant_id) VALUES (:a), (:a), (:b)"),
                {"a": t1, "b": t2},
            )
        async with async_sessionmaker(admin, expire_on_commit=False)() as session:
            who = await load_principal(session, MAP, user)  # a UUID subject
            out["roles"] = sorted((m.scope.id, m.role) for m in who.memberships) == sorted(
                [(str(t1), "admin"), (str(t2), "viewer")]
            )
            out["grants"] = who.grants
            await session.execute(text("SET LOCAL ROLE sa_pg_app"))
            out["no setting"] = (await session.execute(COUNT)).scalar()
            await session.execute(SET_TENANT, {"tenant": str(t1)})
            out["after set_config"] = (await session.execute(COUNT)).scalar()
            await session.commit()
            await session.execute(text("SET LOCAL ROLE sa_pg_app"))
            out["after commit"] = (await session.execute(COUNT)).scalar()
            await session.execute(SET_TENANT, {"tenant": str(t2)})
            out["after repeat"] = (await session.execute(COUNT)).scalar()
    finally:
        async with admin.begin() as conn:
            await conn.execute(text("DROP TABLE IF EXISTS sa_pg_notes"))
            await conn.run_sync(Base.metadata.drop_all)
            await conn.execute(text("DROP ROLE IF EXISTS sa_pg_app"))
        await admin.dispose()
    return out


def test_load_principal_and_the_row_level_security_recipe() -> None:
    assert URL is not None
    out = asyncio.run(scenario(URL))
    assert out == {
        "roles": True,
        "grants": None,
        "no setting": 0,
        "after set_config": 2,
        "after commit": 0,  # the setting ended with the transaction, and nullif keeps it quiet
        "after repeat": 1,
    }
