"""A route can find its own scope: the org is in the request body (issue #8)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from litestar import Litestar, Request, get, post
from litestar.connection import ASGIConnection
from litestar.exceptions import NotFoundException
from litestar.params import FromPath, JSONBody
from litestar.testing import TestClient

from scoped_authz import Membership, Policy, Principal, Scope
from scoped_authz.litestar import Authz, require, role_route_cases


class Role(StrEnum):
    ADMIN = "admin"
    VIEWER = "viewer"


class Cap(StrEnum):
    READ = "read"
    MANAGE_PROJECTS = "manage_projects"


POLICY = Policy(
    {
        Role.ADMIN: frozenset({Cap.READ, Cap.MANAGE_PROJECTS}),
        Role.VIEWER: frozenset({Cap.READ}),
    }
)
ORGS = {"o1", "o2"}
# user -> (role, org)
MEMBERS = {"ana": ("admin", "o1"), "bob": ("viewer", "o1"), "eve": ("admin", "o2")}


async def principal(connection: ASGIConnection[Any, Any, Any, Any]) -> Principal | None:
    user = connection.headers.get("x-user")
    if user is None:
        return None
    role, org = MEMBERS[user]
    return Principal(user, frozenset({Membership(user, Scope("org", org), role)}), None)


async def org_from_path(connection: ASGIConnection[Any, Any, Any, Any]) -> Scope:
    return Scope("org", str(connection.path_params["org_id"]))


async def org_from_body(connection: ASGIConnection[Any, Any, Any, Any]) -> Scope:
    body = await Request(connection.scope, connection.receive).json()
    org_id = str(body.get("org_id"))
    if org_id not in ORGS:
        raise NotFoundException
    return Scope("org", org_id)


@dataclass
class NewProject:
    org_id: str
    name: str


@post("/projects", status_code=201, **require(Cap.MANAGE_PROJECTS, scope=org_from_body))
async def create_project(data: JSONBody[NewProject]) -> dict[str, str]:
    return {"org": data.org_id, "name": data.name}


@get("/orgs/{org_id:str}", **require(Cap.READ))
async def read_org(org_id: FromPath[str]) -> dict[str, str]:
    return {"org": org_id}


AUTHZ = Authz(POLICY, principal, org_from_path)


def make_app() -> Litestar:
    app = Litestar(route_handlers=[create_project, read_org], guards=[AUTHZ.guard])
    AUTHZ.assert_routes(app)
    return app


def create(user: str, org_id: str) -> int:
    with TestClient(make_app()) as client:
        response = client.post(
            "/projects", json={"org_id": org_id, "name": "web"}, headers={"x-user": user}
        )
    return response.status_code


def test_an_admin_creates_a_project_in_the_org_from_the_body() -> None:
    assert create("ana", "o1") == 201


def test_a_viewer_gets_403() -> None:
    assert create("bob", "o1") == 403


def test_a_non_member_gets_404() -> None:
    assert create("eve", "o1") == 404


def test_an_unknown_org_in_the_body_is_the_resolvers_404() -> None:
    assert create("ana", "nope") == 404


def test_the_handler_still_reads_the_body() -> None:
    with TestClient(make_app()) as client:
        response = client.post(
            "/projects", json={"org_id": "o1", "name": "web"}, headers={"x-user": "ana"}
        )
    assert response.json() == {"org": "o1", "name": "web"}


def test_a_route_without_its_own_scope_uses_the_app_resolver() -> None:
    with TestClient(make_app()) as client:
        assert client.get("/orgs/o1", headers={"x-user": "bob"}).status_code == 200
        assert client.get("/orgs/o2", headers={"x-user": "bob"}).status_code == 404


def test_the_boot_check_sees_the_declaration_and_the_table_lists_it() -> None:
    app = make_app()
    assert AUTHZ.route_problems(app) == []
    cases = {(c.method, c.path): c.allowed_roles for c in role_route_cases(app, POLICY)}
    assert cases[("POST", "/projects")] == frozenset({"admin"})
