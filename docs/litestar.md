# Litestar adapter

Use this page to enforce a capability on a Litestar route. Install the extra:

```bash
pip install "scoped-authz[litestar]"
```

The adapter needs Litestar 2.19 or newer. The examples on this page use `FromPath`, which needs
2.23. On an older Litestar, write the plain `str` annotation instead: the adapter does not care.

You write two small functions: one returns the `Principal` of the request, one returns its
`Scope`. The adapter does the rest: one app-level guard, a check at boot, and a table of roles by
route for your tests.

## Example

```python
import asyncio
from enum import StrEnum

from litestar import Litestar, Request, delete, get, post
from litestar.params import FromPath
from litestar.testing import AsyncTestClient

from scoped_authz import Membership, Policy, Principal, Scope
from scoped_authz.litestar import Authz, exempt, get_auth, require, role_route_cases


class Role(StrEnum):
    OWNER = "owner"
    VIEWER = "viewer"


class Cap(StrEnum):
    READ = "read"
    DELETE = "delete"


policy = Policy({Role.OWNER: frozenset(Cap), Role.VIEWER: frozenset({Cap.READ})})
ROLES = {"ana": "owner", "bob": "viewer"}
ORG = Scope("org", "acme")


async def load_principal(connection):
    user = connection.headers.get("x-user")
    if user is None:
        return None  # nobody signed in: 401
    return Principal(user, frozenset({Membership(user, ORG, ROLES[user])}), grants=None)


async def resolve_scope(connection):
    return Scope("project", connection.path_params["project_id"], parent=ORG)


authz = Authz(policy, load_principal, resolve_scope)


@get("/projects/{project_id:str}", **require(Cap.READ))
async def read_project(project_id: FromPath[str], request: Request) -> str:
    return f"{get_auth(request).principal.subject} reads {project_id}"


@delete("/projects/{project_id:str}", status_code=204, **require(Cap.DELETE))
async def delete_project(project_id: FromPath[str]) -> None: ...


@post("/login", **exempt("login itself"))
async def login() -> str:
    return "ok"


app = Litestar([read_project, delete_project, login], guards=[authz.guard])
authz.assert_routes(app)  # raises if a mutating route declares nothing


async def main() -> None:
    async with AsyncTestClient(app) as client:
        for user in ("ana", "bob"):
            response = await client.delete("/projects/web", headers={"x-user": user})
            print(user, "DELETE", response.status_code)
        print((await client.get("/projects/web", headers={"x-user": "bob"})).text)
    for case in role_route_cases(app, policy):
        print(case.method, case.path, sorted(case.allowed_roles))


asyncio.run(main())
```

Output:

```text
ana DELETE 204
bob DELETE 403
bob reads web
DELETE /projects/{project_id:str} ['owner']
GET /projects/{project_id:str} ['owner', 'viewer']
```

## What the guard answers

| Situation | Status |
|---|---|
| `principal` returns `None` | 401 |
| The caller has no membership covering the scope, or the token is pinned elsewhere | 404 (or 403, see `out_of_scope_status`) |
| A member whose roles or token lack the capability | 403, body `requires 'the_capability'` |
| A `signed_in()` route and a token pinned by grants | 403, body `a pinned token cannot use this route`. See below. |
| A declaration written by hand, not with its function | 500 and a log line that names the route. See below. |
| A route with none of the declarations | the guard does nothing |

The 403 names the capability, so a console or CLI can say what to ask for. The 404 names nothing,
so it does not tell the caller that the scope exists. In a handler, `authz.raise_for(decision,
detail="...")` sets the body text.

`principal` and `scope` may raise their own HTTP exceptions. `scope` raises `NotFoundException`
when the scope does not exist for the caller.

## Behaviours to know when you migrate

Use this list when you replace an existing check with the guard. Each row is run by a test:
`tests/test_contract.py` unless noted.

| Case | Answer |
|---|---|
| A token granted on a project, used on its org | 404. A grant on a child scope does not open its parent. |
| A token granted on an environment, used on its project | 404. Same rule. |
| `grants=frozenset()` (an empty set) | 404 on every `require` route and 403 on every `signed_in` route. It locks the token out. |
| A full token with no grant rows | Pass `grants=None`, not an empty set. `None` means not pinned. |
| A token granted on an org, with a role held on that org | The role is the floor: the token only narrows it. |
| A `Controller` with `opt = require(...)` | Every route of the controller, GET included, needs the capability. `tests/test_litestar.py` |
| `Scope(kind, id)` with a UUID or an int as `id` | `TypeError`. Convert with `str()`. `tests/test_examples.py` |
| One gated request | `principal` and `scope` are each called once. If each opens a database session, that is two. |

To use one session, build a small object per request. The `principal` function opens the session,
loads what it needs, and stores the result on `connection.scope["state"]`. The `scope` function
reads it back and opens no new session.

```python
async def principal(connection: ASGIConnection) -> Principal | None:
    async with sessionmaker() as session:
        user = await load_user(session, connection)
        if user is None:
            return None
        connection.scope.setdefault("state", {})["caller"] = user  # your own object
        return await load_principal(session, MEMBERS, user.id)


async def scope(connection: ASGIConnection) -> Scope:
    user = connection.scope["state"]["caller"]  # no second session
    return scope_from_path(user, connection.path_params)
```

`policy.capabilities_at(principal, scope)` returns the capabilities a principal has at a scope,
roles narrowed by grants. Use it to mint a token no wider than its owner.

## A scope that is not in the path

Use `require(cap, scope=resolver)` when one route finds its scope somewhere else, for example an
org id in the request body. The resolver replaces `Authz.scope` for that route only. The boot
check and the role table still see the declaration.

```python
async def org_from_body(connection: ASGIConnection) -> Scope:
    body = await Request(connection.scope, connection.receive).json()
    if body.get("org_id") not in KNOWN_ORGS:
        raise NotFoundException
    return Scope("org", body["org_id"])


@post("/projects", status_code=201, **require(Cap.MANAGE_PROJECTS, scope=org_from_body))
async def create_project(data: JSONBody[NewProject]) -> Project: ...
```

- The guard reads the body first. The handler still reads it after.
- A viewer gets 403, an admin 201, a non-member 404, as on any other route.
- The resolver has the same contract as `Authz.scope`: it raises `NotFoundException` itself when
  the scope does not exist for the caller.

The full example is in `tests/test_litestar_scope.py`.

## A route that needs only a signed-in user

Use `signed_in()` when a route needs a user but no role: a caller's own account, or a product
with no roles where each query already filters by owner. Do not invent a one-role policy for it.

```python
@post("/me/password", **signed_in())
async def change_password() -> None: ...
```

- The guard calls your `principal` function and answers 401 when it returns `None`.
- It reads no scope and runs no policy, so any signed-in user gets through.
- `assert_routes` accepts it, so a mutating route you forgot still stops the boot.
- It is not in `role_route_cases`, which lists capabilities. `route_declarations` lists it as
  `signed_in`.
- `get_auth` does not work on this route, because there is no scope or capability to return.
  `get_principal(request)` works on this route and on a `require` route. It returns the
  `Principal` the guard already loaded, so the handler does not load it again.
- A token pinned by grants gets 403. A token limited to one project or capability should not
  reach account routes. Write `signed_in(allow_pinned=True)` to let a pinned token in. A token
  pinned to nothing (an empty `grants`) gets 403 on every `signed_in` route, with or without it.

## Write the declaration with its function

Write `**require(...)`, `**signed_in()`, `**exempt(...)` or `**pending(...)`. Do not set the
option key by hand, as in `opt={"scoped_authz_require": Cap.X}`. A value of the wrong type does
not count as a declaration.

- `route_problems` and `assert_routes` report the route, for every method, with or without
  `check_reads`.
- `route_declarations` lists it as `invalid`, and `detail` names the keys.
- The guard answers 500 for it, and the log line names the method, the path and the keys. The
  response body says only `Internal Server Error`.

## Try a stricter policy first (shadow mode)

Use `authz.shadow(target_policy, on_deny)` when you move a live system to a stricter policy. The
live policy keeps deciding. The shadow guard asks the target policy the same question and tells
you where it would have said no. It never refuses a request.

```python
def log_would_deny(connection, context, decision):
    logger.warning("would deny %s on %s: %s", context.principal.subject, context.scope, decision)


app = Litestar(
    route_handlers=[...],
    guards=[authz.guard, authz.shadow(TARGET_POLICY, log_would_deny)],
)
```

- Put the shadow guard after `authz.guard`. Before it, the first request fails with a 500: a
  silent shadow would log nothing for a week.
- `on_deny` gets the connection, the `AuthContext` and the `Decision` (`OUT_OF_SCOPE` or
  `MISSING_CAPABILITY`). It may be `async`.
- An error in `on_deny` is logged and does not reach the caller.
- It only runs for routes with `require(...)` that the live guard allowed.
- The target policy needs the same capability names as the live one.

## Check GET routes too

`assert_routes(app)` checks POST, PUT, PATCH and DELETE. Add `check_reads=True` to check GET too.
A GET with none of `require`, `signed_in`, `exempt` or `pending` stops the boot. A product that
returns secrets from a GET needs this.

```python
authz.assert_routes(app, check_reads=True)
```

It is off by default. The routes that Litestar adds itself (OpenAPI docs, static files) are not
checked.

## Routes you have not gated yet

Use `pending("reason")` while you move a product to the guard one route at a time. A pending
route is open: the guard does not check it. The boot check refuses it unless you allow the count.

```python
@post("/v1/old-route", **pending("not migrated: issue 41"))
async def old_route() -> None: ...


authz.assert_routes(app, max_pending=4)
```

- `max_pending` defaults to 0. Set it to today's count. When it is 3, set it to 3. It can only go
  down.
- The error lists every pending route.
- `route_declarations(app)` returns one row per route: `method`, `path`, `kind` (`require`,
  `signed_in`, `exempt`, `pending` or `none`) and `detail` (the capability or the reason). Use it in a test
  to count or list routes. Do not read `handler.opt`.
- `route_declarations` also lists the routes Litestar adds for its OpenAPI docs, as `none`.

## Rules

- Declare with `**require(Cap.X)` on the decorator. On a `Controller`, write
  `opt = require(Cap.X)`. One capability per route.
- Mark a route that needs only a signed-in user with `**signed_in()`.
- Mark a route that has its own authority with `**exempt("reason")`. The reason is required.
- Mark a route that is not gated yet with `**pending("reason")`. See the section above.
- Call `authz.assert_routes(app)` right after `Litestar(...)`. A mutating route (POST, PUT,
  PATCH, DELETE) with none of `require`, `signed_in`, `exempt` or `pending` stops the boot. So does a capability that no
  role holds, and a missing guard.
- A route with another authority, such as an operator gate, passes a predicate to
  `assert_routes`. paas does it this way: a handler is gated when its signature names the
  operator dependency.

  ```python
  authz.assert_routes(
      app,
      has_other_authority=lambda h: "operator_user" in h.parsed_fn_signature.parameters,
  )
  ```

  A route that has an operator gate and also `require(...)` is refused: pick one.
- The guard runs before dependencies. `principal` and `scope` open their own short database
  session.
- A handler that must check inside its body (the scope is in the request body) calls
  `authz.raise_for(policy.decide(...))`. It answers the same status as the guard.
- A WebSocket route is guarded and checked like a POST: it needs `require`, `signed_in`, `exempt` or
  `pending`, and `route_declarations` lists it with the method `WS`. The guard refuses the
  handshake. `role_route_cases` leaves WebSocket routes out.
