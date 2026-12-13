"""Litestar adapter: declare a capability on a route and enforce it in one app-level guard.

Install with ``pip install "scoped-authz[litestar]"``. The core has no Litestar types; this module
is the only place that imports Litestar.

A route says what it needs on its decorator::

    @delete("/{project_id:uuid}", status_code=204, **require(Cap.DELETE_PROJECT))

``Authz.guard`` (``Litestar(guards=[authz.guard])``) reads that declaration before the handler,
the query string or any dependency is looked at. ``Authz.assert_routes`` refuses a route set
where a mutating route declares nothing.
"""

from __future__ import annotations

import inspect
import logging
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Literal, cast

from litestar.exceptions import (
    ImproperlyConfiguredException,
    NotAuthorizedException,
    NotFoundException,
    PermissionDeniedException,
)

from scoped_authz.core import Decision, Policy, Principal, Scope

if TYPE_CHECKING:
    from litestar import Litestar
    from litestar.connection import ASGIConnection
    from litestar.handlers import BaseRouteHandler

logger = logging.getLogger(__name__)

__all__ = [
    "AuthContext",
    "Authz",
    "Exempt",
    "Pending",
    "Requirement",
    "RouteCase",
    "RouteDeclaration",
    "SignedIn",
    "exempt",
    "get_auth",
    "get_principal",
    "http_handlers",
    "pending",
    "require",
    "role_route_cases",
    "route_declarations",
    "signed_in",
    "websocket_handlers",
]

REQUIRE_KEY = "scoped_authz_require"
EXEMPT_KEY = "scoped_authz_exempt"
PENDING_KEY = "scoped_authz_pending"
SIGNED_IN_KEY = "scoped_authz_signed_in"
STATE_KEY = "scoped_authz"
PRINCIPAL_KEY = "scoped_authz_principal"
MUTATING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_READS = frozenset({"GET"})
WEBSOCKET = "WS"
_SKIP_METHODS = frozenset({"OPTIONS", "HEAD"})


ScopeResolver = Callable[["ASGIConnection[Any, Any, Any, Any]"], Awaitable[Scope]]


@dataclass(frozen=True, slots=True)
class Requirement:
    """The capability a route needs, and where to find the scope it acts on.

    ``scope`` is ``None`` when the route uses ``Authz.scope``.
    """

    capability: StrEnum
    scope: ScopeResolver | None = None


@dataclass(frozen=True, slots=True)
class Exempt:
    """A route with its own authority (a login, a webhook signature), and why."""

    reason: str


@dataclass(frozen=True, slots=True)
class Pending:
    """A route that is not gated yet, and why."""

    reason: str


@dataclass(frozen=True, slots=True)
class SignedIn:
    """A route that needs a signed-in principal and nothing else: no scope, no capability.

    ``allow_pinned`` lets a token that grants pin to some capabilities use the route. It is off
    by default, because a pinned token is meant to do less than its owner.
    """

    allow_pinned: bool = False


def require(capability: StrEnum, *, scope: ScopeResolver | None = None) -> dict[str, Any]:
    """Return decorator keywords that declare ``capability`` on a route.

    Spread them into the decorator: ``@get("/x", **require(Cap.READ))``. On a ``Controller``
    class, write ``opt = require(Cap.READ)`` instead. The return type is ``dict[str, Any]`` so
    that strict pyright accepts the spread into Litestar's typed decorator arguments.

    Args:
        capability: What the route needs.
        scope: Finds the ``Scope`` for this route only, in place of ``Authz.scope``. Use it when
            the scope is not where the app-wide resolver looks, for example an org id in the
            request body. Same contract as ``Authz.scope``: it raises ``NotFoundException``
            itself when the scope does not exist for the caller.
    """
    return {REQUIRE_KEY: Requirement(capability, scope)}


def exempt(reason: str) -> dict[str, Any]:
    """Return decorator keywords that mark a route as having its own authority.

    Raises:
        ValueError: If ``reason`` is empty. A reviewer must see why the route is not guarded.
    """
    if not reason.strip():
        raise ValueError("exempt() needs a reason")
    return {EXEMPT_KEY: Exempt(reason)}


def signed_in(*, allow_pinned: bool = False) -> dict[str, Any]:
    """Return decorator keywords for a route that needs a signed-in user and nothing else.

    Use it for a caller's own account routes, and for a product with no roles where ownership is
    enforced in the queries. The guard calls ``Authz.principal`` and answers 401 when it returns
    ``None``. It reads no scope and runs no policy. ``assert_routes`` accepts it as an authority.

    A principal pinned by grants (``grants`` is not ``None``) gets 403 on this route: a token
    that was limited to some projects or capabilities must not reach account routes. A principal
    pinned to nothing (an empty ``grants``) always gets 403.

    Args:
        allow_pinned: Let a principal with a non-empty ``grants`` set use the route.
    """
    return {SIGNED_IN_KEY: SignedIn(allow_pinned)}


def pending(reason: str) -> dict[str, Any]:
    """Return decorator keywords that mark a route as not gated yet.

    The guard does not check it. ``assert_routes`` refuses it unless you allow it with
    ``max_pending``, so the count of open routes can only go down.

    Raises:
        ValueError: If ``reason`` is empty. A reviewer must see why the route is still open.
    """
    if not reason.strip():
        raise ValueError("pending() needs a reason")
    return {PENDING_KEY: Pending(reason)}


@dataclass(frozen=True, slots=True)
class AuthContext:
    """What the guard decided for this request."""

    principal: Principal
    scope: Scope
    capability: StrEnum


def get_auth(connection: ASGIConnection[Any, Any, Any, Any]) -> AuthContext:
    """Return the ``AuthContext`` the guard stored for this request.

    Raises:
        ImproperlyConfiguredException: If the guard did not check this route.
    """
    state: dict[str, Any] = connection.scope.get("state") or {}  # pyright: ignore[reportUnknownMemberType]
    context = state.get(STATE_KEY)
    if not isinstance(context, AuthContext):
        raise ImproperlyConfiguredException(
            "no AuthContext on this request: declare require(...) on the route and install "
            "authz.guard"
        )
    return context


def get_principal(connection: ASGIConnection[Any, Any, Any, Any]) -> Principal:
    """Return the ``Principal`` the guard loaded for this request.

    Works on a ``require`` route and on a ``signed_in`` route, so a handler does not load the
    principal a second time.

    Raises:
        ImproperlyConfiguredException: If the guard did not check this route.
    """
    state: dict[str, Any] = connection.scope.get("state") or {}  # pyright: ignore[reportUnknownMemberType]
    context = state.get(STATE_KEY)
    if isinstance(context, AuthContext):
        return context.principal
    principal = state.get(PRINCIPAL_KEY)
    if not isinstance(principal, Principal):
        raise ImproperlyConfiguredException(
            "no Principal on this request: declare require(...) or signed_in() on the route and "
            "install authz.guard"
        )
    return principal


def http_handlers(app: Litestar) -> Iterator[tuple[str, str, BaseRouteHandler]]:
    """Yield ``(method, path template, handler)`` for every HTTP route.

    OPTIONS, HEAD and WebSocket routes are skipped.
    """
    for route in app.routes:
        handler_map = getattr(route, "route_handler_map", None)
        if handler_map is None:
            continue
        for method, entry in handler_map.items():
            if method in _SKIP_METHODS:
                continue
            yield method, route.path, entry[0] if isinstance(entry, tuple) else entry


def websocket_handlers(app: Litestar) -> Iterator[tuple[str, str, BaseRouteHandler]]:
    """Yield ``("WS", path template, handler)`` for every WebSocket route."""
    for route in app.routes:
        handler = getattr(route, "route_handler", None)
        if handler is not None and not hasattr(route, "route_handler_map"):
            yield WEBSOCKET, route.path, handler


def _all_handlers(app: Litestar) -> Iterator[tuple[str, str, BaseRouteHandler]]:
    yield from http_handlers(app)
    yield from websocket_handlers(app)


def _opts(handler: BaseRouteHandler) -> dict[str, Any]:
    # Litestar merges app, router and controller ``opt`` into ``handler.opt`` when it builds the app.
    return handler.opt


def _from_litestar(handler: BaseRouteHandler) -> bool:
    """True for a route Litestar adds itself (OpenAPI docs, static files)."""
    fn: Any = getattr(handler, "fn", None)
    fn = getattr(fn, "value", fn)  # older Litestar wraps the function
    return str(getattr(fn, "__module__", "")).startswith("litestar.")


_DECLARATIONS: dict[str, tuple[str, type]] = {
    REQUIRE_KEY: ("require", Requirement),
    SIGNED_IN_KEY: ("signed_in", SignedIn),
    EXEMPT_KEY: ("exempt", Exempt),
    PENDING_KEY: ("pending", Pending),
}


@dataclass(frozen=True, slots=True)
class _Declared:
    """What a route's options hold: the valid declarations, and the keys with a wrong type."""

    kinds: tuple[str, ...]
    invalid: tuple[str, ...]


def _declared(opts: dict[str, Any]) -> _Declared:
    """Classify the declaration keys with one rule, shared by the guard and the audit.

    A key counts only when its value is the object its function returns. A raw value, such as
    ``opt={"scoped_authz_require": Cap.X}``, is ``invalid``: it must never pass as a declaration.
    """
    kinds: list[str] = []
    invalid: list[str] = []
    for key, (name, cls) in _DECLARATIONS.items():
        value = opts.get(key)
        if value is None:
            continue
        (kinds if isinstance(value, cls) else invalid).append(name)
    return _Declared(tuple(kinds), tuple(invalid))


def _no_other_authority(_handler: BaseRouteHandler) -> bool:
    return False


type PolicyFor[R: str, C: StrEnum] = Callable[
    [ASGIConnection[Any, Any, Any, Any]], Awaitable[Policy[R, C]]
]


@dataclass(frozen=True, slots=True)
class Authz[R: str, C: StrEnum]:
    """Wires a ``Policy`` to Litestar: the guard, the boot check and the Decision-to-HTTP mapping.

    Args:
        policy: The role to capability map. Or a function that returns the ``Policy`` for this
            request, for roles loaded at run time (see ``scoped_authz.dynamic``). It runs after
            ``principal`` and before ``scope``. The boot check cannot then know which
            capabilities a role holds, so it skips that one check.
        principal: Returns the caller as a ``Principal``, or ``None`` when nobody is signed in
            (the guard answers 401). It may raise its own HTTP exception. It opens its own short
            database session: guards run before dependencies.
        scope: Returns the ``Scope`` (with its ``parent`` chain) the request acts on. It raises
            ``NotFoundException`` itself when the scope does not exist for the caller. A route
            can use its own with ``require(cap, scope=...)``.
        out_of_scope_status: The status for ``Decision.OUT_OF_SCOPE``: 404 hides that the scope
            exists, 403 does not.
    """

    policy: Policy[R, C] | PolicyFor[R, C]
    principal: Callable[[ASGIConnection[Any, Any, Any, Any]], Awaitable[Principal | None]]
    scope: Callable[[ASGIConnection[Any, Any, Any, Any]], Awaitable[Scope]]
    out_of_scope_status: Literal[403, 404] = 404

    async def guard(
        self, connection: ASGIConnection[Any, Any, Any, Any], handler: BaseRouteHandler
    ) -> None:
        """Enforce the capability a route declared. Returns at once for any other route.

        Raises:
            ImproperlyConfiguredException: If a declaration key holds something other than what
                ``require``, ``signed_in``, ``exempt`` or ``pending`` returns. The route fails
                closed (500) and the message names it.
        """
        opts = _opts(handler)
        declared = _declared(opts)
        if declared.invalid:
            raise ImproperlyConfiguredException(
                f"{getattr(connection, 'method', WEBSOCKET)} {connection.url.path}: "
                f"{', '.join(declared.invalid)} was not declared with its function: write "
                "`**require(...)`, `**signed_in()`, `**exempt(...)` or `**pending(...)`"
            )
        requirement = opts.get(REQUIRE_KEY)
        if not isinstance(requirement, Requirement):
            signed = opts.get(SIGNED_IN_KEY)
            if isinstance(signed, SignedIn):
                await self._check_signed_in(connection, signed)
            return
        principal = await self.principal(connection)
        if principal is None:
            raise NotAuthorizedException
        policy = await self.policy(connection) if callable(self.policy) else self.policy
        scope = await (requirement.scope or self.scope)(connection)
        capability = cast("C", requirement.capability)
        decision = policy.decide(principal, capability, scope)
        # Name the capability in a 403, so a console can say what to ask for. Never in a 404:
        # that answer must not tell the caller that the scope exists.
        detail = f"requires '{capability}'" if decision is Decision.MISSING_CAPABILITY else None
        self.raise_for(decision, detail=detail)
        state: dict[str, Any] = connection.scope.setdefault("state", {})  # pyright: ignore[reportUnknownMemberType]
        state[STATE_KEY] = AuthContext(principal, scope, capability)

    async def _check_signed_in(
        self, connection: ASGIConnection[Any, Any, Any, Any], signed: SignedIn
    ) -> None:
        principal = await self.principal(connection)
        if principal is None:
            raise NotAuthorizedException
        pinned_out = principal.grants is not None and (
            not signed.allow_pinned or not principal.grants
        )
        if pinned_out:
            raise PermissionDeniedException(detail="a pinned token cannot use this route")
        state: dict[str, Any] = connection.scope.setdefault("state", {})  # pyright: ignore[reportUnknownMemberType]
        state[PRINCIPAL_KEY] = principal

    def shadow(
        self,
        target: Policy[Any, Any],
        on_deny: Callable[
            [ASGIConnection[Any, Any, Any, Any], AuthContext, Decision], Awaitable[None] | None
        ],
    ) -> Callable[[ASGIConnection[Any, Any, Any, Any], BaseRouteHandler], Awaitable[None]]:
        """Return a guard that never refuses, to try a stricter policy on live traffic.

        Install it after ``authz.guard``: ``Litestar(guards=[authz.guard, authz.shadow(...)])``.
        For each request the live guard allowed, it asks ``target`` the same question. When the
        answer is not ``ALLOWED``, it calls ``on_deny(connection, auth_context, decision)``
        (sync or async). The request goes on either way. An error in ``on_deny`` is logged and
        does not reach the caller.

        Raises:
            ImproperlyConfiguredException: At request time, if the shadow guard runs on a
                ``require`` route before ``authz.guard`` did. A silent shadow would log nothing.
        """

        async def shadow_guard(
            connection: ASGIConnection[Any, Any, Any, Any], handler: BaseRouteHandler
        ) -> None:
            if not isinstance(_opts(handler).get(REQUIRE_KEY), Requirement):
                return
            context = get_auth(connection)
            decision = target.decide(context.principal, context.capability, context.scope)
            if decision is Decision.ALLOWED:
                return
            try:
                result = on_deny(connection, context, decision)
                if inspect.isawaitable(result):
                    await result
            except Exception:
                logger.exception("scoped-authz shadow: on_deny failed")

        return shadow_guard

    def raise_for(self, decision: Decision, *, detail: str | None = None) -> None:
        """Raise the HTTP exception for ``decision``. Does nothing for ``ALLOWED``.

        A handler that checks inside its body calls this, so it answers the same status as the
        guard. ``detail`` is the text of the response body. Without it, Litestar's default text
        is used ("Not Found", "Permission denied").
        """
        if decision is Decision.ALLOWED:
            return
        if decision is Decision.OUT_OF_SCOPE and self.out_of_scope_status == 404:  # noqa: PLR2004
            raise NotFoundException(detail=detail or "")
        raise PermissionDeniedException(detail=detail or "")

    def route_problems(
        self,
        app: Litestar,
        *,
        has_other_authority: Callable[[BaseRouteHandler], bool] = _no_other_authority,
        max_pending: int = 0,
        check_reads: bool = False,
    ) -> list[str]:
        """Return every way ``app`` breaks the rules, as readable lines. Empty means sound.

        A mutating route, and every WebSocket route, needs exactly one of: ``require``,
        ``signed_in``, ``exempt``, or an authority that ``has_other_authority`` recognizes (for
        example an operator gate). A declared capability must be held by at least one role. The
        guard must be installed on the app.

        A route marked ``pending`` is open. More than ``max_pending`` of them is a problem, and
        the lines list every one. Pin ``max_pending`` to today's count: it can only go down.

        By default only POST, PUT, PATCH, DELETE and WebSocket routes need a declaration. With
        ``check_reads=True`` a GET needs one too, except the routes Litestar adds itself (OpenAPI
        docs, static files).
        """
        needs_authority = (MUTATING | _READS if check_reads else MUTATING) | {WEBSOCKET}
        problems: list[str] = []
        open_routes: list[str] = []
        known = None if callable(self.policy) else self.policy.capabilities
        for method, path, handler in _all_handlers(app):
            opts = _opts(handler)
            requirement = opts.get(REQUIRE_KEY)
            declared = _declared(opts)
            homes = [
                *declared.kinds,
                *(["other authority"] if has_other_authority(handler) else []),
            ]
            if (
                isinstance(requirement, Requirement)
                and known is not None
                and requirement.capability not in known
            ):
                problems.append(
                    f"{method} {path}: capability {requirement.capability!r} is held by no role"
                )
            if "pending" in declared.kinds:
                open_routes.append(f"{method} {path}")
            if declared.invalid:
                problems.append(
                    f"{method} {path}: {', '.join(declared.invalid)} was not declared with its "
                    "function: write `**require(...)`, `**signed_in()`, `**exempt(...)` or "
                    "`**pending(...)`. The guard answers 500 on this route"
                )
            elif method in needs_authority and not homes and not _from_litestar(handler):
                kind = {"WS": "websocket route"}.get(method) or (
                    "mutating route" if method in MUTATING else "read route"
                )
                problems.append(
                    f"{method} {path}: {kind} with no authority: declare "
                    "`**require(...)`, `**signed_in()` or `**exempt(reason)` on its decorator"
                )
            elif len(homes) > 1:
                problems.append(f"{method} {path}: declares more than one of {', '.join(homes)}")
        if len(open_routes) > max_pending:
            problems.append(
                f"{len(open_routes)} pending routes, at most {max_pending} allowed: "
                + ", ".join(open_routes)
            )
        guards: list[Any] = list(app.guards)  # pyright: ignore[reportUnknownArgumentType,reportUnknownMemberType]
        if self.guard not in guards:
            problems.append("authz.guard is not an app-level guard: no capability is enforced")
        return problems

    def assert_routes(
        self,
        app: Litestar,
        *,
        has_other_authority: Callable[[BaseRouteHandler], bool] = _no_other_authority,
        max_pending: int = 0,
        check_reads: bool = False,
    ) -> None:
        """Raise ``RuntimeError`` listing every problem ``route_problems`` finds.

        Call it right after ``Litestar(...)``. ``app.routes`` is empty in ``on_app_init``, and
        ``on_startup`` does not run for an app built without a lifespan.
        """
        problems = self.route_problems(
            app,
            has_other_authority=has_other_authority,
            max_pending=max_pending,
            check_reads=check_reads,
        )
        if problems:
            raise RuntimeError("route authorization is fail-open:\n  " + "\n  ".join(problems))


@dataclass(frozen=True, slots=True)
class RouteCase:
    """One route and the roles that may use it: a row of the role-by-route table."""

    method: str
    path: str
    capability: str
    allowed_roles: frozenset[str]


@dataclass(frozen=True, slots=True)
class RouteDeclaration:
    """What one route declares.

    ``kind`` is ``require``, ``signed_in``, ``exempt``, ``pending``, ``none`` or ``invalid``.
    ``detail`` is the capability for ``require``, the reason for ``exempt`` and ``pending``, the
    names of the wrong-typed declarations for ``invalid``, and ``None`` for ``signed_in`` and
    ``none``. An ``invalid`` route answers 500: a declaration key holds a raw value.
    """

    method: str
    path: str
    kind: Literal["require", "signed_in", "exempt", "pending", "none", "invalid"]
    detail: str | None


def route_declarations(app: Litestar) -> list[RouteDeclaration]:
    """Return what every HTTP route declares, sorted by path and method.

    Use it in a product test, for example to count the ``pending`` routes, so the test never reads
    ``handler.opt``. A route that has none of the declarations is ``none``. The routes that
    Litestar adds for its OpenAPI docs are listed too, as ``none``. A WebSocket route has the
    method ``WS``.
    """
    rows: list[RouteDeclaration] = []
    for method, path, handler in _all_handlers(app):
        opts = _opts(handler)
        requirement = opts.get(REQUIRE_KEY)
        exempted = opts.get(EXEMPT_KEY)
        pended = opts.get(PENDING_KEY)
        invalid = _declared(opts).invalid
        if invalid:
            rows.append(RouteDeclaration(method, path, "invalid", ", ".join(invalid)))
        elif isinstance(requirement, Requirement):
            rows.append(RouteDeclaration(method, path, "require", str(requirement.capability)))
        elif isinstance(opts.get(SIGNED_IN_KEY), SignedIn):
            rows.append(RouteDeclaration(method, path, "signed_in", None))
        elif isinstance(exempted, Exempt):
            rows.append(RouteDeclaration(method, path, "exempt", exempted.reason))
        elif isinstance(pended, Pending):
            rows.append(RouteDeclaration(method, path, "pending", pended.reason))
        else:
            rows.append(RouteDeclaration(method, path, "none", None))
    return sorted(rows, key=lambda row: (row.path, row.method))


def role_route_cases(app: Litestar, policy: Policy[Any, Any]) -> list[RouteCase]:
    """Return one ``RouteCase`` per route that declares a capability, sorted by path and method.

    It makes no HTTP call. Parametrize a test over the cases: sign in as each role and assert
    that the allowed roles are not refused and every other role gets 403.
    """
    cases = [
        RouteCase(
            method,
            path,
            str(requirement.capability),
            policy.roles_with(requirement.capability),
        )
        for method, path, handler in http_handlers(app)
        if isinstance(requirement := _opts(handler).get(REQUIRE_KEY), Requirement)
    ]
    return sorted(cases, key=lambda case: (case.path, case.method))
