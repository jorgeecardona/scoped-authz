"""The status table a product sees over HTTP, shaped like paas (issues #5 and #7).

Roles and tokens are held on an org, its project and its environment. One app, one table: each row
is who calls, which route, and the status and the body the guard answers.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

import pytest
from litestar import Litestar, delete, get
from litestar.connection import ASGIConnection
from litestar.params import FromPath
from litestar.testing import TestClient

from scoped_authz import Grant, Membership, Policy, Principal, Scope
from scoped_authz.litestar import Authz, require


class Role(StrEnum):
    ADMIN = "admin"
    VIEWER = "viewer"


class Cap(StrEnum):
    READ = "read"
    MANAGE = "manage_resources"


POLICY = Policy({Role.ADMIN: frozenset(Cap), Role.VIEWER: frozenset({Cap.READ})})

ORG = Scope("org", "o1")
OTHER_ORG = Scope("org", "o2")
PROJECT = Scope("project", "p1", parent=ORG)
ENV = Scope("environment", "p1-prod", parent=PROJECT)
SCOPES = {"o1": ORG, "o2": OTHER_ORG, "p1": PROJECT, "p1-prod": ENV}

# caller header -> Principal
READ_ONLY = frozenset({Cap.READ})
CALLERS: dict[str, Principal] = {
    "admin": Principal("ana", frozenset({Membership("ana", ORG, Role.ADMIN)}), None),
    "viewer": Principal("bob", frozenset({Membership("bob", ORG, Role.VIEWER)}), None),
    "outsider": Principal("eve", frozenset({Membership("eve", OTHER_ORG, Role.ADMIN)}), None),
    # an admin's token pinned to one project, to its environment, and to nothing
    "token-project": Principal(
        "ana",
        frozenset({Membership("ana", ORG, Role.ADMIN)}),
        frozenset({Grant(PROJECT, frozenset(Cap))}),
    ),
    "token-env": Principal(
        "ana",
        frozenset({Membership("ana", ORG, Role.ADMIN)}),
        frozenset({Grant(ENV, frozenset(Cap))}),
    ),
    "token-read-only": Principal(
        "ana",
        frozenset({Membership("ana", ORG, Role.ADMIN)}),
        frozenset({Grant(ORG, frozenset({Cap.READ}))}),
    ),
    "token-empty": Principal("ana", frozenset({Membership("ana", ORG, Role.ADMIN)}), frozenset()),
}
CALLS: Counter[str] = Counter()


async def principal(connection: ASGIConnection[Any, Any, Any, Any]) -> Principal | None:
    CALLS["principal"] += 1
    return CALLERS.get(connection.headers.get("x-caller", ""))


async def scope(connection: ASGIConnection[Any, Any, Any, Any]) -> Scope:
    CALLS["scope"] += 1
    return SCOPES[str(connection.path_params["scope_id"])]


@get("/scopes/{scope_id:str}", **require(Cap.READ))
async def read_scope(scope_id: FromPath[str]) -> str:
    return scope_id


@delete("/scopes/{scope_id:str}", status_code=204, **require(Cap.MANAGE))
async def delete_scope(scope_id: FromPath[str]) -> None:
    return None


AUTHZ = Authz(POLICY, principal, scope)
APP = Litestar(route_handlers=[read_scope, delete_scope], guards=[AUTHZ.guard])
AUTHZ.assert_routes(APP)


def call(method: str, scope_id: str, caller: str | None) -> tuple[int, str]:
    headers = {} if caller is None else {"x-caller": caller}
    with TestClient(APP) as client:
        response = client.request(method, f"/scopes/{scope_id}", headers=headers)
    return response.status_code, response.text


NEEDS = "requires 'manage_resources'"


@dataclass(frozen=True)
class Row:
    caller: str | None
    method: str
    scope_id: str
    status: int
    has: str = ""
    lacks: str = ""


ROWS = [
    # the paas status table
    Row(None, "GET", "o1", 401),
    Row("outsider", "GET", "o1", 404, lacks="manage_resources"),
    Row("viewer", "DELETE", "o1", 403, has=NEEDS),
    Row("admin", "DELETE", "o1", 204),
    Row("token-project", "GET", "o2", 404),
    Row("token-project", "GET", "p1", 200),
    Row("token-read-only", "GET", "o1", 200),
    Row("token-read-only", "DELETE", "o1", 403, has=NEEDS),
    # found while migrating (issue #7)
    Row("token-project", "GET", "o1", 404),  # a grant on a child does not open the parent
    Row("token-env", "GET", "p1", 404),  # an environment grant does not open its project
    Row("token-env", "GET", "p1-prod", 200),
    Row("token-empty", "GET", "o1", 404),  # an empty grant set locks the token out
    Row("admin", "GET", "p1-prod", 200),  # a role on the org reaches every child
]


@pytest.mark.parametrize("row", ROWS, ids=lambda row: f"{row.caller}-{row.method}-{row.scope_id}")
def test_the_status_table(row: Row) -> None:
    code, body = call(row.method, row.scope_id, row.caller)
    assert code == row.status
    assert row.has in body
    assert not row.lacks or row.lacks not in body


def test_a_404_names_nothing() -> None:
    _, body = call("DELETE", "o1", "outsider")
    assert "manage_resources" not in body
    assert "o1" not in body


def test_raise_for_takes_a_detail() -> None:
    from litestar.exceptions import PermissionDeniedException

    from scoped_authz import Decision

    with pytest.raises(PermissionDeniedException, match="needs more"):
        AUTHZ.raise_for(Decision.MISSING_CAPABILITY, detail="needs more")


def test_one_gated_request_calls_principal_and_scope_once() -> None:
    CALLS.clear()
    call("GET", "o1", "admin")
    assert dict(CALLS) == {"principal": 1, "scope": 1}
