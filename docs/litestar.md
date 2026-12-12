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
| A member whose roles or token lack the capability | 403 |
| A route with no `require(...)` | the guard does nothing |

`principal` and `scope` may raise their own HTTP exceptions. `scope` raises `NotFoundException`
when the scope does not exist for the caller.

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
- WebSocket routes are not checked.
