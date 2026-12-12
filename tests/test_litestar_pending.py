"""Routes not gated yet: ``pending`` and the count ratchet (issue #2)."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

import pytest
from litestar import Litestar, get, post
from litestar.connection import ASGIConnection
from litestar.testing import TestClient

from scoped_authz import Policy, Principal, Scope
from scoped_authz.litestar import (
    Authz,
    RouteDeclaration,
    exempt,
    pending,
    require,
    route_declarations,
)


class Role(StrEnum):
    OWNER = "owner"


class Cap(StrEnum):
    READ = "read"


POLICY = Policy({Role.OWNER: frozenset(Cap)})


async def principal(_connection: ASGIConnection[Any, Any, Any, Any]) -> Principal | None:
    return None


async def scope(_connection: ASGIConnection[Any, Any, Any, Any]) -> Scope:
    return Scope("org", "o1")


AUTHZ = Authz(POLICY, principal, scope)


@get("/gated", **require(Cap.READ))
async def gated() -> str:
    return "gated"


@post("/login", **exempt("login itself"))
async def login() -> str:
    return "ok"


@post("/old/a", **pending("not migrated: paas issue 41"))
async def old_a() -> str:
    return "a"


@post("/old/b", **pending("not migrated: paas issue 42"))
async def old_b() -> str:
    return "b"


@get("/bare")
async def bare() -> str:
    return "bare"


@post("/both", **pending("later"), **exempt("and exempt"))
async def both() -> str:
    return "both"


def app_with(*handlers: Any) -> Litestar:
    return Litestar(route_handlers=list(handlers), guards=[AUTHZ.guard], openapi_config=None)


def test_pending_needs_a_reason() -> None:
    with pytest.raises(ValueError, match="reason"):
        pending(" ")


def test_the_guard_does_not_check_a_pending_route() -> None:
    with TestClient(app_with(gated, old_a)) as client:
        assert client.post("/old/a").status_code == 201


def test_a_pending_route_is_refused_unless_allowed() -> None:
    app = app_with(gated, login, old_a, old_b)
    problems = AUTHZ.route_problems(app)
    assert problems == ["2 pending routes, at most 0 allowed: POST /old/a, POST /old/b"]
    with pytest.raises(RuntimeError, match="2 pending routes"):
        AUTHZ.assert_routes(app)


def test_max_pending_pins_the_count() -> None:
    app = app_with(gated, login, old_a, old_b)
    AUTHZ.assert_routes(app, max_pending=2)
    AUTHZ.assert_routes(app, max_pending=3)  # a lower real count never fails
    with pytest.raises(RuntimeError, match="2 pending routes, at most 1 allowed"):
        AUTHZ.assert_routes(app, max_pending=1)


def test_a_new_pending_route_breaks_the_pinned_count() -> None:
    before = app_with(gated, old_a)
    AUTHZ.assert_routes(before, max_pending=1)
    after = app_with(gated, old_a, old_b)
    with pytest.raises(RuntimeError, match="2 pending routes, at most 1 allowed"):
        AUTHZ.assert_routes(after, max_pending=1)


def test_pending_counts_as_an_authority_for_a_mutating_route() -> None:
    assert AUTHZ.route_problems(app_with(gated, old_a), max_pending=1) == []


def test_pending_and_another_declaration_is_refused() -> None:
    problems = AUTHZ.route_problems(app_with(gated, both), max_pending=1)
    assert any("declares more than one of exempt, pending" in line for line in problems)


def test_route_declarations_list_every_route_without_reading_opt() -> None:
    rows = route_declarations(app_with(gated, login, old_a, bare))
    assert rows == [
        RouteDeclaration("GET", "/bare", "none", None),
        RouteDeclaration("GET", "/gated", "require", "read"),
        RouteDeclaration("POST", "/login", "exempt", "login itself"),
        RouteDeclaration("POST", "/old/a", "pending", "not migrated: paas issue 41"),
    ]


def test_a_product_can_pin_the_count_from_the_declarations() -> None:
    rows = route_declarations(app_with(gated, old_a, old_b))
    assert sum(row.kind == "pending" for row in rows) == 2
