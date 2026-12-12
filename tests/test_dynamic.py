"""Roles loaded at run time (SA-9): same rules, the data comes from the customer."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

import pytest
from litestar import Litestar, delete, get
from litestar.connection import ASGIConnection
from litestar.testing import TestClient

from scoped_authz import Decision, Membership, Policy, Principal, Scope
from scoped_authz.dynamic import policy_from_data
from scoped_authz.litestar import Authz, require


class Cap(StrEnum):
    READ = "read"
    DELETE = "delete"


ORG = Scope("org", "o1")


def principal_with(role: str) -> Principal:
    return Principal("ana", frozenset({Membership("ana", ORG, role)}), grants=None)


def test_the_policy_decides_like_a_static_one() -> None:
    policy = policy_from_data(Cap, {"editor": ["read", "delete"], "reader": ["read"]})
    assert policy.decide(principal_with("editor"), Cap.DELETE, ORG) is Decision.ALLOWED
    assert policy.decide(principal_with("reader"), Cap.DELETE, ORG) is Decision.MISSING_CAPABILITY
    assert policy.decide(principal_with("ghost"), Cap.READ, ORG) is Decision.MISSING_CAPABILITY
    assert policy.roles == {"editor", "reader"}


def test_roles_held_on_the_chain_still_add_up() -> None:
    policy = policy_from_data(Cap, {"reader": ["read"], "deleter": ["delete"]})
    project = Scope("project", "p1", parent=ORG)
    both = Principal(
        "ana",
        frozenset({Membership("ana", ORG, "reader"), Membership("ana", project, "deleter")}),
        grants=None,
    )
    assert policy.capabilities_at(both, project) == {Cap.READ, Cap.DELETE}


def test_an_unknown_capability_is_refused_and_every_bad_entry_is_listed() -> None:
    with pytest.raises(ValueError, match="role 'a' holds unknown capability 'fly'") as error:
        policy_from_data(Cap, {"a": ["read", "fly"], "b": ["swim"], " ": []})
    assert "role 'b' holds unknown capability 'swim'" in str(error.value)
    assert "empty name" in str(error.value)


# ---- over HTTP: a role edited at run time applies to the next request, per tenant ------------
STORE: dict[str, dict[str, list[str]]] = {}


async def principal(connection: ASGIConnection[Any, Any, Any, Any]) -> Principal | None:
    user = connection.headers.get("x-user")
    if user is None:
        return None
    tenant = connection.headers["x-tenant"]
    return Principal(user, frozenset({Membership(user, Scope("org", tenant), "staff")}), None)


async def scope(connection: ASGIConnection[Any, Any, Any, Any]) -> Scope:
    return Scope("org", connection.headers["x-tenant"])


async def policy_for(connection: ASGIConnection[Any, Any, Any, Any]) -> Policy[str, Cap]:
    return policy_from_data(Cap, STORE[connection.headers["x-tenant"]])


@get("/things", **require(Cap.READ))
async def read_things() -> str:
    return "things"


@delete("/things", status_code=204, **require(Cap.DELETE))
async def delete_things() -> None:
    return None


AUTHZ = Authz(policy_for, principal, scope)


def app() -> Litestar:
    legacy = Litestar(
        route_handlers=[read_things, delete_things], guards=[AUTHZ.guard], openapi_config=None
    )
    AUTHZ.assert_routes(legacy)  # the capability check is skipped, the rest still runs
    return legacy


def delete_as(client: TestClient[Litestar], tenant: str) -> int:
    return client.delete("/things", headers={"x-user": "ana", "x-tenant": tenant}).status_code


def test_a_role_edited_at_run_time_applies_to_the_next_request() -> None:
    STORE.clear()
    STORE["t1"] = {"staff": ["read"]}
    with TestClient(app()) as client:
        assert delete_as(client, "t1") == 403
        STORE["t1"] = {"staff": ["read", "delete"]}  # the customer edits the role
        assert delete_as(client, "t1") == 204


def test_each_tenant_has_its_own_roles() -> None:
    STORE.clear()
    STORE["t1"] = {"staff": ["read", "delete"]}
    STORE["t2"] = {"staff": ["read"]}
    with TestClient(app()) as client:
        assert delete_as(client, "t1") == 204
        assert delete_as(client, "t2") == 403
