"""``check_reads=True``: a GET with no declaration fails the boot check (issue #6)."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

import pytest
from litestar import Litestar, get
from litestar.connection import ASGIConnection

from scoped_authz import Policy, Principal, Scope
from scoped_authz.litestar import Authz, exempt, http_handlers, pending, require, signed_in


class Role(StrEnum):
    OWNER = "owner"


class Cap(StrEnum):
    READ = "read"


async def principal(_connection: ASGIConnection[Any, Any, Any, Any]) -> Principal | None:
    return None


async def scope(_connection: ASGIConnection[Any, Any, Any, Any]) -> Scope:
    return Scope("org", "o1")


AUTHZ = Authz(Policy({Role.OWNER: frozenset(Cap)}), principal, scope)


@get("/secrets")
async def secrets() -> str:
    return "connection strings"


@get("/gated", **require(Cap.READ))
async def gated() -> str:
    return "gated"


@get("/me", **signed_in())
async def me() -> str:
    return "me"


@get("/health", **exempt("liveness probe"))
async def health() -> str:
    return "ok"


@get("/later", **pending("not gated yet"))
async def later() -> str:
    return "later"


def app_with(*handlers: Any, openapi: bool = False) -> Litestar:
    return Litestar(
        route_handlers=list(handlers),
        guards=[AUTHZ.guard],
        openapi_config=None if not openapi else Litestar([]).openapi_config,
    )


def test_a_get_with_no_declaration_passes_by_default() -> None:
    AUTHZ.assert_routes(app_with(secrets, gated))


def test_check_reads_refuses_a_get_with_no_declaration() -> None:
    with pytest.raises(RuntimeError, match=r"GET /secrets: read route with no authority"):
        AUTHZ.assert_routes(app_with(secrets, gated), check_reads=True)


def test_every_declaration_satisfies_check_reads() -> None:
    app = app_with(gated, me, health, later)
    AUTHZ.assert_routes(app, check_reads=True, max_pending=1)


def test_litestars_own_docs_routes_are_not_flagged() -> None:
    app = app_with(gated, openapi=True)
    assert any(path.startswith("/schema") for _, path, _ in http_handlers(app))
    assert AUTHZ.route_problems(app, check_reads=True) == []
