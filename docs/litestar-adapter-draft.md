# Litestar adapter: API draft 2

Draft 2026-12-12, revised after a Fable review checked against Litestar 2.23 source. Extra:
`scoped-authz[litestar]`. Module: `scoped_authz.litestar`. The core has no Litestar types.

## What the adapter does

1. A route declares what it needs on its decorator: `**require(Cap.X)`.
2. One app-level guard reads that declaration before the handler runs.
3. The guard asks the product for a `Principal` and a `Scope`, then calls `Policy.decide`.
4. After the app is built, one function refuses a route set where a mutating route declares nothing.
5. One function builds the role-by-route table for a test.

Authentication stays in the product. The adapter never reads a token or a cookie.

## Declaring a route

```python
@delete("/{project_id:uuid}", status_code=204, **require(Cap.DELETE_PROJECT))
async def delete_project(project_id: UUID, request: Request) -> None:
    auth = get_auth(request)          # AuthContext, set by the guard

@post("/auth/login", **exempt("login itself"))
async def login(...) -> ...: ...
```

- `require(cap)` returns `{"scoped_authz": Requirement(cap)}`. Litestar keeps unknown decorator
  keywords in `handler.opt` (checked in Litestar 2.23, `handlers/base.py`).
- `exempt(reason)` returns `{"scoped_authz": Exempt(reason)}`. The reason is required. It is for
  routes with their own authority: a login, a webhook signature, an unmigrated route
  (`exempt("unmigrated: membership only")`). One capability per route: accounting and paas never
  pass two.
- On a `Controller`, write `opt = require(cap)`; the spread does not work on a class.
- Both `require` and `exempt` on one route is a boot error. Either is allowed on any HTTP method.

## The Authz object

```python
authz = Authz(
    policy=POLICY,               # Policy[Role, Cap]
    principal=load_principal,    # async (ASGIConnection) -> Principal | None
    scope=resolve_scope,         # async (ASGIConnection) -> Scope
    out_of_scope_status=404,     # 404 or 403 for Decision.OUT_OF_SCOPE
)
app = Litestar(route_handlers=[...], guards=[authz.guard])
authz.assert_routes(app)         # raises at construction; see "Boot check"
```

A frozen dataclass. No plugin: a guard and one call cover paas and accounting.

- The guard returns at once for a route with no `Requirement`, before calling `principal`. Reads
  and exempt routes pay nothing.
- `principal` returns `None` for nobody signed in: 401. It may raise its own HTTP exception
  (paas answers 401 for an `mcp:read` token; accounting answers 401 for a missing header).
- `scope` returns a `Scope` with its `parent` chain, built from path params and the database. It
  raises `NotFoundException` itself when the scope does not exist for the caller. It never returns
  `None`: a declared capability with no resolvable scope is a wiring bug and must be loud.
- Then `Policy.decide`: `ALLOWED` continues, `OUT_OF_SCOPE` answers `out_of_scope_status`,
  `MISSING_CAPABILITY` answers 403.
- The guard runs before dependencies, so the two callables open their own short database session.
- `authz.raise_for(decision)` is the same Decision-to-HTTP mapping as a public method. A handler
  that checks inside its body (paas `POST /v1/projects`: the org is in the body) uses it and
  answers the same status as the guard.

## AuthContext

```python
@dataclass(frozen=True, slots=True)
class AuthContext:
    principal: Principal
    scope: Scope
    capability: str

def get_auth(connection: ASGIConnection) -> AuthContext: ...
```

The guard stores it in `connection.scope.setdefault("state", {})`. `connection.state` loses the
write (paas `auth.py` documents this). Litestar injects dependencies by name, so no `auth`
dependency is registered: accounting already has one named `auth`. `get_auth` raises
`ImproperlyConfiguredException` on a route the guard did not check.

## Boot check

```python
def route_problems(
    app: Litestar,
    policy: Policy[Any, Any],
    *,
    has_other_authority: Callable[[BaseRouteHandler], bool] = lambda h: False,
) -> list[str]: ...
```

`authz.assert_routes(app, has_other_authority=...)` calls it and raises `RuntimeError` listing
every problem. Call it right after `Litestar(...)`: `app.routes` is empty in `on_app_init`, and
`on_startup` never runs for an app built without a lifespan (a test, a schema export).

A problem is any of:

- a mutating route (POST, PUT, PATCH, DELETE) with no `require`, no `exempt`, and no other
  authority;
- a route with two of those;
- a declared capability that no role holds (typo or dead);
- the guard is not installed on the app.

`has_other_authority` is a predicate on the handler. paas passes "the signature names
`operator_user`". OPTIONS and HEAD are skipped. WebSocket routes are skipped: the check reads HTTP
routes only, and a guard refusal on a websocket is untested.

## Role-by-route table

```python
@dataclass(frozen=True, slots=True)
class RouteCase:
    method: str
    path: str
    capability: str
    allowed_roles: frozenset[str]

def role_route_cases(app: Litestar, policy: Policy[Any, Any]) -> list[RouteCase]: ...
```

Reads the declared capabilities and the policy. No HTTP call. The product parametrizes one test
over the cases, signs in as each role, and asserts the allowed roles are not refused and every
other role gets 403. The adapter ships the cases, not the sign-in.

## Core change this needs

`Policy` has only a private `_by_role`. Add public, read-only accessors: `roles` (the role names
in the map) and `capabilities` (every capability any role holds). The boot check and the table
read them.

## Not in this adapter

Authentication. Reading the database. The operator gate (an operator is not a role; the
`has_other_authority` predicate only lets the product say a route has one). A fixed table.
WebSocket routes. FastAPI (second adapter, same core).

## Review log

- Fable, 2026-12-12: keep `**require` spread; one `scope` callable; one capability; `exempt` on
  any method; plain guard plus a call, no plugin. Fixed here: boot check timing, `auth`
  dependency name collision, `connection.scope` state, public `Policy` accessors, controllers,
  operator routes, unmigrated routes, scope in the body, callables that raise, undeclared routes,
  websockets.
