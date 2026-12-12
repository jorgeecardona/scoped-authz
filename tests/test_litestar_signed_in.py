"""A route that needs a signed-in user and nothing else (issue #4)."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

import pytest
from litestar import Litestar, delete, get, post
from litestar.connection import ASGIConnection
from litestar.testing import TestClient

from scoped_authz import Policy, Principal, Scope
from scoped_authz.litestar import Authz, RouteDeclaration, require, route_declarations, signed_in


class Role(StrEnum):
    OWNER = "owner"


class Cap(StrEnum):
    READ = "read"


POLICY = Policy({Role.OWNER: frozenset(Cap)})
SCOPE_CALLS: list[int] = []


async def principal(connection: ASGIConnection[Any, Any, Any, Any]) -> Principal | None:
    user = connection.headers.get("x-user")
    return None if user is None else Principal(user, frozenset(), grants=None)


async def scope(_connection: ASGIConnection[Any, Any, Any, Any]) -> Scope:
    SCOPE_CALLS.append(1)
    return Scope("org", "o1")


AUTHZ = Authz(POLICY, principal, scope)


@post("/me/password", **signed_in())
async def change_password() -> str:
    return "changed"


@get("/gated", **require(Cap.READ))
async def gated() -> str:
    return "gated"


@delete("/forgotten", status_code=204)
async def forgotten() -> None:
    return None


@post("/both", **signed_in(), **require(Cap.READ))
async def both() -> str:
    return "both"


def app_with(*handlers: Any) -> Litestar:
    return Litestar(route_handlers=list(handlers), guards=[AUTHZ.guard], openapi_config=None)


def test_anonymous_gets_401() -> None:
    with TestClient(app_with(change_password)) as client:
        assert client.post("/me/password").status_code == 401


def test_any_principal_gets_through_with_no_role_and_no_scope() -> None:
    SCOPE_CALLS.clear()
    with TestClient(app_with(change_password)) as client:
        response = client.post("/me/password", headers={"x-user": "nobody-with-a-role"})
    assert response.status_code == 201
    assert SCOPE_CALLS == []


def test_a_mutating_route_with_no_declaration_fails_the_boot_check() -> None:
    with pytest.raises(RuntimeError, match=r"DELETE /forgotten.*signed_in\(\)"):
        AUTHZ.assert_routes(app_with(change_password, gated, forgotten))


def test_signed_in_is_a_valid_authority() -> None:
    assert AUTHZ.route_problems(app_with(change_password, gated)) == []


def test_signed_in_and_require_on_one_route_is_refused() -> None:
    problems = AUTHZ.route_problems(app_with(both))
    assert any("declares more than one of require, signed_in" in line for line in problems)


def test_route_declarations_name_it() -> None:
    assert route_declarations(app_with(change_password, gated)) == [
        RouteDeclaration("GET", "/gated", "require", "read"),
        RouteDeclaration("POST", "/me/password", "signed_in", None),
    ]
