"""The Litestar and SQLAlchemy adapters together, the way a product wires them."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from litestar import Litestar, Request, delete, get
from litestar.connection import ASGIConnection
from litestar.exceptions import NotFoundException
from litestar.params import FromPath
from litestar.testing import TestClient
from sqlalchemy import ForeignKey, Integer, String, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from scoped_authz import Grant, Policy, Principal, Scope
from scoped_authz.litestar import Authz, get_auth, require, role_route_cases
from scoped_authz.sqlalchemy import MembershipMap, load_principal


class Base(DeclarativeBase):
    pass


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(Integer)


class OrgMember(Base):
    __tablename__ = "org_members"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(Integer)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    role: Mapped[str] = mapped_column(String)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)


class Role(StrEnum):
    OWNER = "owner"
    VIEWER = "viewer"


class Cap(StrEnum):
    READ = "read"
    DELETE = "delete"


POLICY = Policy({Role.OWNER: frozenset(Cap), Role.VIEWER: frozenset({Cap.READ})})
MEMBERS = MembershipMap(OrgMember.user_id, OrgMember.org_id, OrgMember.role, "org")


def sessions(connection: ASGIConnection[Any, Any, Any, Any]) -> async_sessionmaker[AsyncSession]:
    factory: async_sessionmaker[AsyncSession] = connection.app.state.sessions
    return factory


async def principal(connection: ASGIConnection[Any, Any, Any, Any]) -> Principal | None:
    header = connection.headers.get("x-user")
    if header is None:
        return None
    async with sessions(connection)() as session:
        loaded = await load_principal(session, MEMBERS, int(header))
    pin = connection.headers.get("x-pin-project")  # a token pinned to one project
    if pin is None:
        return loaded
    org = Scope("org", "1")
    grants = frozenset({Grant(Scope("project", pin, parent=org), frozenset({"read"}))})
    return Principal(loaded.subject, loaded.memberships, grants)


async def scope(connection: ASGIConnection[Any, Any, Any, Any]) -> Scope:
    project_id = int(connection.path_params["project_id"])
    async with sessions(connection)() as session:
        org_id = (
            await session.execute(select(Project.org_id).where(Project.id == project_id))
        ).scalar_one_or_none()
    if org_id is None:
        raise NotFoundException
    return Scope("project", str(project_id), parent=Scope("org", str(org_id)))


authz = Authz(POLICY, principal, scope)


@get("/projects/{project_id:int}", **require(Cap.READ))
async def read_project(project_id: FromPath[int], request: Request[Any, Any, Any]) -> str:
    return f"{get_auth(request).scope.id}:{get_auth(request).scope.parent}"


@delete("/projects/{project_id:int}", status_code=204, **require(Cap.DELETE))
async def delete_project(project_id: FromPath[int]) -> None:
    return None


async def seed(factory: async_sessionmaker[AsyncSession]) -> None:
    async with factory() as session, session.begin():
        session.add_all(
            [
                User(id=1),
                User(id=2),
                Project(id=1, org_id=1),
                Project(id=2, org_id=1),
                Project(id=3, org_id=2),
                OrgMember(org_id=1, user_id=1, role="owner"),
                OrgMember(org_id=1, user_id=2, role="viewer"),
            ]
        )


def make_app() -> Litestar:
    engine = create_async_engine("sqlite+aiosqlite://")
    factory = async_sessionmaker(engine, expire_on_commit=False)

    async def startup(app: Litestar) -> None:
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        await seed(factory)
        app.state.sessions = factory

    app = Litestar([read_project, delete_project], guards=[authz.guard], on_startup=[startup])
    authz.assert_routes(app)
    return app


def test_roles_come_from_the_database() -> None:
    with TestClient(make_app()) as client:
        owner, viewer = {"x-user": "1"}, {"x-user": "2"}
        assert client.delete("/projects/1", headers=owner).status_code == 204
        assert client.delete("/projects/1", headers=viewer).status_code == 403
        assert client.get("/projects/1", headers=viewer).status_code == 200


def test_the_chain_comes_from_the_database() -> None:
    with TestClient(make_app()) as client:
        response = client.get("/projects/1", headers={"x-user": "1"})
        assert response.status_code == 200
        assert "Scope(kind='org', id='1'" in response.text


def test_another_orgs_project_and_a_missing_project_are_both_404() -> None:
    with TestClient(make_app()) as client:
        owner = {"x-user": "1"}
        assert client.get("/projects/3", headers=owner).status_code == 404
        assert client.get("/projects/99", headers=owner).status_code == 404


def test_a_user_with_no_membership_is_404_and_nobody_is_401() -> None:
    with TestClient(make_app()) as client:
        assert client.get("/projects/1", headers={"x-user": "7"}).status_code == 404
        assert client.get("/projects/1").status_code == 401


def test_a_pinned_token_only_narrows() -> None:
    with TestClient(make_app()) as client:
        pinned = {"x-user": "1", "x-pin-project": "1"}
        assert client.get("/projects/1", headers=pinned).status_code == 200
        assert client.delete("/projects/1", headers=pinned).status_code == 403  # owner, but pinned
        assert client.get("/projects/2", headers=pinned).status_code == 404  # pinned elsewhere


def test_the_role_table_matches_what_the_app_does() -> None:
    app = make_app()
    cases = role_route_cases(app, POLICY)
    assert {(c.method, c.capability): c.allowed_roles for c in cases} == {
        ("GET", "read"): {"owner", "viewer"},
        ("DELETE", "delete"): {"owner"},
    }
