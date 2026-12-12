from __future__ import annotations

from enum import StrEnum
from typing import Any

import pytest
from litestar import Controller, Litestar, Request, delete, get, post
from litestar.connection import ASGIConnection
from litestar.di import NamedDependency, Provide
from litestar.exceptions import ImproperlyConfiguredException, NotFoundException
from litestar.params import FromPath
from litestar.testing import TestClient

from scoped_authz import Decision, Membership, Policy, Principal, Scope
from scoped_authz.litestar import (
    Authz,
    exempt,
    get_auth,
    http_handlers,
    require,
    role_route_cases,
)


class Role(StrEnum):
    OWNER = "owner"
    VIEWER = "viewer"


class Cap(StrEnum):
    READ = "read"
    DELETE = "delete"
    UNUSED = "unused"


POLICY = Policy(
    {
        Role.OWNER: frozenset({Cap.READ, Cap.DELETE}),
        Role.VIEWER: frozenset({Cap.READ}),
    }
)
ORG = Scope("org", "o1")
# user id -> (role, org the role is held in)
MEMBERS = {"ana": ("owner", "o1"), "bob": ("viewer", "o1"), "eve": ("owner", "o2")}


async def load_principal(connection: ASGIConnection[Any, Any, Any, Any]) -> Principal | None:
    user = connection.headers.get("x-user")
    if user is None:
        return None
    role, org = MEMBERS[user]
    return Principal(user, frozenset({Membership(user, Scope("org", org), role)}), None)


async def resolve_scope(connection: ASGIConnection[Any, Any, Any, Any]) -> Scope:
    project_id = connection.path_params.get("project_id", "p1")
    if project_id == "missing":
        raise NotFoundException
    return Scope("project", str(project_id), parent=ORG)


@get("/projects/{project_id:str}", **require(Cap.READ))
async def read_project(
    project_id: FromPath[str], request: Request[Any, Any, Any]
) -> dict[str, str]:
    auth = get_auth(request)
    return {"scope": auth.scope.id, "who": auth.principal.subject}


@delete("/projects/{project_id:str}", status_code=204, **require(Cap.DELETE))
async def delete_project(project_id: FromPath[str]) -> None:
    return None


@post("/login", **exempt("login itself"))
async def login() -> dict[str, str]:
    return {"ok": "yes"}


@get("/health")
async def health() -> dict[str, str]:
    return {"ok": "yes"}


@get("/no-guard-context")
async def no_context(request: Request[Any, Any, Any]) -> str:
    return str(get_auth(request))


def make_app(authz: Authz[Role, Cap], *handlers: Any) -> Litestar:
    return Litestar(
        route_handlers=list(handlers or [read_project, delete_project, login, health]),
        guards=[authz.guard],
    )


AUTHZ = Authz(POLICY, load_principal, resolve_scope)


def test_allowed_and_context() -> None:
    with TestClient(make_app(AUTHZ)) as client:
        response = client.get("/projects/p1", headers={"x-user": "bob"})
    assert response.status_code == 200
    assert response.json() == {"scope": "p1", "who": "bob"}


def test_missing_capability_is_403() -> None:
    with TestClient(make_app(AUTHZ)) as client:
        assert client.delete("/projects/p1", headers={"x-user": "bob"}).status_code == 403
        assert client.delete("/projects/p1", headers={"x-user": "ana"}).status_code == 204


def test_not_signed_in_is_401() -> None:
    with TestClient(make_app(AUTHZ)) as client:
        assert client.get("/projects/p1").status_code == 401


def test_out_of_scope_status_is_configurable() -> None:
    with TestClient(make_app(AUTHZ)) as client:
        assert client.get("/projects/p1", headers={"x-user": "eve"}).status_code == 404
    loud = Authz(POLICY, load_principal, resolve_scope, out_of_scope_status=403)
    with TestClient(make_app(loud)) as client:
        assert client.get("/projects/p1", headers={"x-user": "eve"}).status_code == 403


def test_scope_callable_can_raise_its_own_404() -> None:
    with TestClient(make_app(AUTHZ)) as client:
        assert client.get("/projects/missing", headers={"x-user": "ana"}).status_code == 404


def test_undeclared_and_exempt_routes_skip_the_guard() -> None:
    with TestClient(make_app(AUTHZ)) as client:
        assert client.get("/health").status_code == 200
        assert client.post("/login").status_code == 201


def test_get_auth_without_the_guard_is_loud() -> None:
    with TestClient(make_app(AUTHZ, no_context), raise_server_exceptions=False) as client:
        assert client.get("/no-guard-context").status_code == 500
    with pytest.raises(ImproperlyConfiguredException):
        get_auth(ASGIConnection({"type": "http", "state": {}}))  # type: ignore[arg-type]


def test_exempt_needs_a_reason() -> None:
    with pytest.raises(ValueError, match="reason"):
        exempt("  ")


def test_raise_for_matches_the_guard() -> None:
    AUTHZ.raise_for(Decision.ALLOWED)
    with pytest.raises(NotFoundException):
        AUTHZ.raise_for(Decision.OUT_OF_SCOPE)


# ---- boot check -------------------------------------------------------------------------------
@post("/things")
async def bare_post() -> None:
    return None


@post("/both", **require(Cap.READ), **exempt("why"))
async def both() -> None:
    return None


@get("/dead", **require(Cap.UNUSED))
async def dead_capability() -> None:
    return None


@post("/operator")
async def operator_route() -> None:
    return None


def test_a_sound_app_has_no_problems() -> None:
    assert AUTHZ.route_problems(make_app(AUTHZ)) == []
    AUTHZ.assert_routes(make_app(AUTHZ))


def test_a_mutating_route_with_no_authority_is_refused() -> None:
    app = make_app(AUTHZ, bare_post)
    problems = AUTHZ.route_problems(app)
    assert any("POST /things" in line and "no authority" in line for line in problems)
    with pytest.raises(RuntimeError, match="POST /things"):
        AUTHZ.assert_routes(app)


def test_two_declarations_on_one_route_are_refused() -> None:
    problems = AUTHZ.route_problems(make_app(AUTHZ, both))
    assert any("POST /both" in line and "more than one" in line for line in problems)


def test_a_capability_no_role_holds_is_refused() -> None:
    problems = AUTHZ.route_problems(make_app(AUTHZ, dead_capability))
    assert any("held by no role" in line for line in problems)


def test_another_authority_passes_the_check() -> None:
    app = make_app(AUTHZ, operator_route)
    assert (
        AUTHZ.route_problems(app, has_other_authority=lambda h: h.handler_name == "operator_route")
        == []
    )


def test_the_guard_must_be_installed() -> None:
    app = Litestar(route_handlers=[read_project])
    assert any("not an app-level guard" in line for line in AUTHZ.route_problems(app))


def test_a_controller_declares_with_opt() -> None:
    class Things(Controller):
        path = "/c"
        opt = require(Cap.DELETE)

        @delete("/{thing_id:str}", status_code=204)
        async def remove(self, thing_id: FromPath[str]) -> None:
            return None

    app = make_app(AUTHZ, Things)
    assert AUTHZ.route_problems(app) == []
    with TestClient(app) as client:
        assert client.delete("/c/x", headers={"x-user": "bob"}).status_code == 403
        assert client.delete("/c/x", headers={"x-user": "ana"}).status_code == 204


# ---- role-by-route table ----------------------------------------------------------------------
def test_role_route_cases_come_from_the_policy() -> None:
    cases = role_route_cases(make_app(AUTHZ), POLICY)
    assert [(c.method, c.path, c.capability) for c in cases] == [
        ("DELETE", "/projects/{project_id:str}", "delete"),
        ("GET", "/projects/{project_id:str}", "read"),
    ]
    by_cap = {c.capability: c.allowed_roles for c in cases}
    assert by_cap == {"delete": {"owner"}, "read": {"owner", "viewer"}}


def test_every_case_is_enforced_by_http() -> None:
    app = make_app(AUTHZ)
    users = {"owner": "ana", "viewer": "bob"}
    with TestClient(app) as client:
        for case in role_route_cases(app, POLICY):
            for role, user in users.items():
                url = case.path.replace("{project_id:str}", "p1")
                response = client.request(case.method, url, headers={"x-user": user})
                assert (response.status_code != 403) == (role in case.allowed_roles)


def test_http_handlers_skip_head_and_options() -> None:
    methods = {method for method, _path, _handler in http_handlers(make_app(AUTHZ))}
    assert methods <= {"GET", "POST", "DELETE", "PUT", "PATCH"}


# ---- an operator gate, the way paas declares it -----------------------------------------------
async def operator_user() -> str:
    return "operator"


@post("/v1/admin/restart", dependencies={"operator_user": Provide(operator_user)})
async def restart(operator_user: NamedDependency[str]) -> str:
    return operator_user


@post("/v1/admin/forgot", dependencies={"operator_user": Provide(operator_user)})
async def forgot() -> None:
    return None


def names_operator_gate(handler: Any) -> bool:
    """The paas rule: a handler is gated when its signature names ``operator_user``."""
    return "operator_user" in handler.parsed_fn_signature.parameters


def test_an_operator_gate_in_the_signature_counts_as_another_authority() -> None:
    app = make_app(AUTHZ, restart, forgot)
    problems = AUTHZ.route_problems(app, has_other_authority=names_operator_gate)
    assert len(problems) == 1
    assert problems[0].startswith("POST /v1/admin/forgot: mutating route with no authority")
    # without the predicate, both routes are refused
    assert len(AUTHZ.route_problems(app)) == 2


def test_an_operator_route_that_also_declares_a_capability_is_refused() -> None:
    @post(
        "/v1/admin/both",
        dependencies={"operator_user": Provide(operator_user)},
        **require(Cap.READ),
    )
    async def both_authorities(operator_user: NamedDependency[str]) -> str:
        return operator_user

    problems = AUTHZ.route_problems(
        make_app(AUTHZ, both_authorities), has_other_authority=names_operator_gate
    )
    assert any("more than one of require, other authority" in line for line in problems)
