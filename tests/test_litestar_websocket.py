"""WebSocket routes are guarded and checked at boot like HTTP routes."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

import pytest
from litestar import Litestar, WebSocket, websocket
from litestar.connection import ASGIConnection
from litestar.exceptions import WebSocketDisconnect
from litestar.testing import TestClient

from scoped_authz import Membership, Policy, Principal, Scope
from scoped_authz.litestar import Authz, RouteDeclaration, require, route_declarations

ORG = Scope("org", "o1")


class Role(StrEnum):
    OWNER = "owner"
    VIEWER = "viewer"


class Cap(StrEnum):
    LIVE = "live"


POLICY = Policy({Role.OWNER: frozenset(Cap), Role.VIEWER: frozenset()})


async def principal(connection: ASGIConnection[Any, Any, Any, Any]) -> Principal | None:
    user = connection.headers.get("x-user")
    if user is None:
        return None
    role = Role.OWNER if user == "ana" else Role.VIEWER
    return Principal(user, frozenset({Membership(user, ORG, role)}), None)


async def scope(_connection: ASGIConnection[Any, Any, Any, Any]) -> Scope:
    return ORG


AUTHZ = Authz(POLICY, principal, scope)


@websocket("/live", **require(Cap.LIVE))
async def live(socket: WebSocket[Any, Any, Any]) -> None:
    await socket.accept()
    await socket.send_text("hello")
    await socket.close()


@websocket("/open")
async def open_socket(socket: WebSocket[Any, Any, Any]) -> None:
    await socket.accept()
    await socket.close()


def app_with(*handlers: Any) -> Litestar:
    return Litestar(route_handlers=list(handlers), guards=[AUTHZ.guard], openapi_config=None)


def test_a_websocket_with_a_declaration_is_enforced() -> None:
    with TestClient(app_with(live)) as client:
        with client.websocket_connect("/live", headers={"x-user": "ana"}) as socket:
            assert socket.receive_text() == "hello"
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect("/live", headers={"x-user": "bob"}),
        ):
            pass
        with pytest.raises(WebSocketDisconnect), client.websocket_connect("/live"):
            pass


def test_the_boot_check_refuses_a_websocket_with_no_declaration() -> None:
    with pytest.raises(RuntimeError, match=r"WS /open: websocket route with no authority"):
        AUTHZ.assert_routes(app_with(live, open_socket))


def test_a_declared_websocket_passes_the_boot_check() -> None:
    AUTHZ.assert_routes(app_with(live))


def test_route_declarations_list_a_websocket_as_ws() -> None:
    assert route_declarations(app_with(live, open_socket)) == [
        RouteDeclaration("WS", "/live", "require", "live"),
        RouteDeclaration("WS", "/open", "none", None),
    ]
