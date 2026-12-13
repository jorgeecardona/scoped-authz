"""A declaration written by hand never passes as one, and a pinned token stays out of account routes."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from litestar import Litestar, Request, get, post
from litestar.connection import ASGIConnection
from litestar.testing import TestClient

from scoped_authz import Grant, Membership, Policy, Principal, Scope
from scoped_authz.litestar import (
    Authz,
    RouteDeclaration,
    get_principal,
    require,
    route_declarations,
    signed_in,
)


class Role(StrEnum):
    OWNER = "owner"


class Cap(StrEnum):
    READ = "read"
    DELETE = "delete"


POLICY = Policy({Role.OWNER: frozenset(Cap)})
ORG = Scope("org", "o1")


async def principal(connection: ASGIConnection[Any, Any, Any, Any]) -> Principal | None:
    user = connection.headers.get("x-user")
    if user is None:
        return None
    owner = frozenset({Membership(user, ORG, Role.OWNER)})
    pin = connection.headers.get("x-pin")
    if pin is None:
        return Principal(user, owner, grants=None)
    caps: frozenset[str] = frozenset(pin.split(",")) if pin else frozenset()
    grants = frozenset({Grant(ORG, caps)}) if caps else frozenset[Grant]()
    return Principal(user, owner, grants=grants)


async def scope(_connection: ASGIConnection[Any, Any, Any, Any]) -> Scope:
    return ORG


AUTHZ = Authz(POLICY, principal, scope)


def app_with(*handlers: Any) -> Litestar:
    return Litestar(route_handlers=list(handlers), guards=[AUTHZ.guard], openapi_config=None)


@post("/raw-require", opt={"scoped_authz_require": Cap.DELETE})
async def raw_require() -> str:
    return "open"


@post("/raw-signed-in", scoped_authz_signed_in=True)
async def raw_signed_in() -> str:
    return "open"


@post("/raw-exempt", opt={"scoped_authz_exempt": "because"})
async def raw_exempt() -> str:
    return "open"


@get("/raw-pending", opt={"scoped_authz_pending": True})
async def raw_pending() -> str:
    return "open"


RAW_ROUTES = (raw_require, raw_signed_in, raw_exempt, raw_pending)


def test_a_hand_written_declaration_is_a_boot_problem() -> None:
    problems = AUTHZ.route_problems(app_with(*RAW_ROUTES))
    for path in ("/raw-require", "/raw-signed-in", "/raw-exempt", "/raw-pending"):
        assert any(path in line and "not declared with its function" in line for line in problems)


def test_a_hand_written_declaration_is_listed_as_invalid() -> None:
    kinds = {row.path: (row.kind, row.detail) for row in route_declarations(app_with(*RAW_ROUTES))}
    assert kinds["/raw-require"] == ("invalid", "require")
    assert kinds["/raw-signed-in"] == ("invalid", "signed_in")
    assert kinds["/raw-exempt"] == ("invalid", "exempt")
    assert kinds["/raw-pending"] == ("invalid", "pending")


def test_a_hand_written_declaration_fails_closed() -> None:
    with TestClient(app_with(*RAW_ROUTES)) as client:
        for path in ("/raw-require", "/raw-signed-in", "/raw-exempt"):
            assert client.post(path).status_code == 500, path
        assert client.get("/raw-pending").status_code == 500


@post("/me/password", **signed_in())
async def change_password(request: Request[Any, Any, Any]) -> str:
    return get_principal(request).subject


@post("/me/export", **signed_in(allow_pinned=True))
async def export_data(request: Request[Any, Any, Any]) -> str:
    return get_principal(request).subject


@get("/gated", **require(Cap.READ))
async def gated(request: Request[Any, Any, Any]) -> str:
    return get_principal(request).subject


@get("/unguarded")
async def unguarded(request: Request[Any, Any, Any]) -> str:
    return get_principal(request).subject


def test_a_pinned_token_cannot_use_a_signed_in_route() -> None:
    with TestClient(app_with(change_password)) as client:
        response = client.post("/me/password", headers={"x-user": "ana", "x-pin": "read"})
    assert response.status_code == 403
    assert "pinned token" in response.text


def test_a_token_pinned_to_nothing_cannot_use_a_signed_in_route() -> None:
    with TestClient(app_with(change_password, export_data)) as client:
        for path in ("/me/password", "/me/export"):
            response = client.post(path, headers={"x-user": "ana", "x-pin": ""})
            assert response.status_code == 403, path


def test_allow_pinned_lets_a_pinned_token_in() -> None:
    with TestClient(app_with(export_data)) as client:
        response = client.post("/me/export", headers={"x-user": "ana", "x-pin": "read"})
    assert response.status_code == 201


def test_an_unpinned_principal_uses_signed_in_routes() -> None:
    with TestClient(app_with(change_password)) as client:
        assert client.post("/me/password", headers={"x-user": "ana"}).status_code == 201


def test_the_handler_reads_the_principal_the_guard_loaded() -> None:
    with TestClient(app_with(change_password, gated)) as client:
        assert client.post("/me/password", headers={"x-user": "ana"}).text == "ana"
        assert client.get("/gated", headers={"x-user": "ana"}).text == "ana"


def test_get_principal_refuses_a_route_the_guard_did_not_check() -> None:
    with TestClient(app_with(unguarded), raise_server_exceptions=False) as client:
        assert client.get("/unguarded", headers={"x-user": "ana"}).status_code == 500


def test_route_declarations_still_name_a_good_route() -> None:
    assert route_declarations(app_with(gated)) == [
        RouteDeclaration("GET", "/gated", "require", "read")
    ]
