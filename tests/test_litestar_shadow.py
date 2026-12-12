"""Shadow mode: try a stricter policy on live traffic, never refuse (issue #3)."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

import pytest
from litestar import Litestar, delete, get
from litestar.connection import ASGIConnection
from litestar.testing import TestClient

from scoped_authz import Decision, Membership, Policy, Principal, Scope
from scoped_authz import litestar as litestar_adapter
from scoped_authz.litestar import AuthContext, Authz, require


class Role(StrEnum):
    MEMBER = "member"


class Cap(StrEnum):
    READ = "read"
    DELETE = "delete"


# The live policy lets every member do everything. The target is the stricter matrix.
LIVE = Policy({Role.MEMBER: frozenset(Cap)})
TARGET = Policy({Role.MEMBER: frozenset({Cap.READ})})
ORG = Scope("org", "o1")


async def principal(connection: ASGIConnection[Any, Any, Any, Any]) -> Principal | None:
    user = connection.headers.get("x-user")
    if user is None:
        return None
    return Principal(user, frozenset({Membership(user, ORG, Role.MEMBER)}), None)


async def scope(_connection: ASGIConnection[Any, Any, Any, Any]) -> Scope:
    return ORG


@get("/things", **require(Cap.READ))
async def read_things() -> str:
    return "things"


@delete("/things", status_code=204, **require(Cap.DELETE))
async def delete_things() -> None:
    return None


@get("/open")
async def open_route() -> str:
    return "open"


AUTHZ = Authz(LIVE, principal, scope)
HANDLERS = [read_things, delete_things, open_route]
SEEN: list[tuple[str, str, Decision]] = []
LOGGED: list[str] = []


def record(
    _connection: ASGIConnection[Any, Any, Any, Any], context: AuthContext, d: Decision
) -> None:
    SEEN.append((context.principal.subject, str(context.capability), d))


async def record_async(
    connection: ASGIConnection[Any, Any, Any, Any], context: AuthContext, d: Decision
) -> None:
    record(connection, context, d)


def app(on_deny: Any = record, *, shadow_first: bool = False) -> Litestar:
    shadow = AUTHZ.shadow(TARGET, on_deny)
    guards = [shadow, AUTHZ.guard] if shadow_first else [AUTHZ.guard, shadow]
    return Litestar(route_handlers=HANDLERS, guards=guards, openapi_config=None)


@pytest.fixture(autouse=True)
def clear_seen() -> None:
    SEEN.clear()


def test_the_live_policy_allows_the_target_denies_and_on_deny_runs_once() -> None:
    with TestClient(app()) as client:
        response = client.delete("/things", headers={"x-user": "ana"})
    assert response.status_code == 204
    assert SEEN == [("ana", "delete", Decision.MISSING_CAPABILITY)]


def test_an_async_on_deny_is_awaited() -> None:
    with TestClient(app(record_async)) as client:
        assert client.delete("/things", headers={"x-user": "ana"}).status_code == 204
    assert len(SEEN) == 1


def test_nothing_is_logged_when_the_target_allows() -> None:
    with TestClient(app()) as client:
        assert client.get("/things", headers={"x-user": "ana"}).status_code == 200
    assert SEEN == []


def test_the_live_guard_still_refuses_and_the_shadow_stays_quiet() -> None:
    with TestClient(app()) as client:
        assert client.get("/things").status_code == 401
    assert SEEN == []


def test_a_route_with_no_declaration_is_not_shadowed() -> None:
    with TestClient(app()) as client:
        assert client.get("/open", headers={"x-user": "ana"}).status_code == 200
    assert SEEN == []


def record_error(message: str) -> None:
    LOGGED.append(message)


def test_an_error_in_on_deny_never_reaches_the_caller(monkeypatch: pytest.MonkeyPatch) -> None:
    LOGGED.clear()
    # Litestar replaces the logging config at app start, so watch the logger call itself.
    monkeypatch.setattr(litestar_adapter.logger, "exception", record_error)

    def broken(*_args: object) -> None:
        raise RuntimeError("log sink is down")

    with TestClient(app(broken)) as client:
        assert client.delete("/things", headers={"x-user": "ana"}).status_code == 204
    assert LOGGED == ["scoped-authz shadow: on_deny failed"]


def test_a_shadow_guard_before_the_live_guard_is_loud() -> None:
    with TestClient(app(shadow_first=True), raise_server_exceptions=False) as client:
        assert client.delete("/things", headers={"x-user": "ana"}).status_code == 500
