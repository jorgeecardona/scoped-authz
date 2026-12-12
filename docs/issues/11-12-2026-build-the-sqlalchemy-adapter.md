---
title: Build the SQLAlchemy adapter (MembershipSource, optional mixin, loader, session hook)
status: done
area: core
owner: null
filed: 2026-12-11
scope: M
verify: test
fixed_in: bd71c8c
---

Source: `ACCESS-CONTROL-STANDARD.md`, section "Library".

## Done

- Extra `scoped-authz[sqlalchemy]`.
- `MembershipSource` protocol, an optional declarative mixin (`user_id`, scope kind and id, `role`), an async loader that returns a `Principal`, and an optional session hook (crm sets `crm.current_tenant_id`).
- This adapter is the only place that builds `Scope.parent`. It calls `str()` on every id.
- No migrations and no fixed table.


## API draft 1 (2026-12-12, before Fable review)

Module `scoped_authz.sqlalchemy`. Extra `scoped-authz[sqlalchemy]` (SQLAlchemy 2, async). No
migrations, no fixed table. The adapter builds `Membership` and `Scope.parent`; the Litestar
adapter's `principal` and `scope` callables call it.

Facts from the three products (read 2026-12-12):

- crm `Membership`: `user_id`, `tenant_id` (UUID), `role`. One level. Sets
  `SET LOCAL crm.current_tenant_id = '<uuid>'` with an f-string, because `SET LOCAL` takes no bound
  parameter.
- accounting `CompanyMembership`: `user_id`, `company_id` (int), `role`, plus `is_active`. The
  loader needs a filter.
- paas `OrgMember`: `org_id`, `user_id`, `role`. A project's org comes from `projects.org_id`, an
  environment's project from its own row: the chain is read from the database.

```python
@dataclass(frozen=True, slots=True)
class MembershipMap:
    """Where a product keeps its memberships. Read-only description of an existing table."""
    user_id: InstrumentedAttribute[Any]
    scope_id: InstrumentedAttribute[Any]
    role: InstrumentedAttribute[Any]
    scope_kind: str                       # a constant: "tenant", "company", "org"
    where: ColumnElement[bool] | None = None   # accounting: Membership.is_active.is_(True)

async def load_memberships(
    session: AsyncSession, source: MembershipMap, subject: object
) -> frozenset[Membership]: ...
```

- One `SELECT scope_id, role WHERE user_id = :subject [AND where]`.
- `str()` on every id. A role that is an `Enum` becomes its `.value`. The role stays a plain `str`,
  so an unknown value denies and does not raise.
- The membership `Scope` has no parent. `Scope` equality ignores `parent`, so it still matches
  the same scope built with its full chain.

```python
@dataclass(frozen=True, slots=True)
class Level:
    kind: str
    id: InstrumentedAttribute[Any]                      # Project.id
    parent: tuple[str, InstrumentedAttribute[Any]] | None = None   # ("org", Project.org_id)

@dataclass(frozen=True, slots=True)
class ScopeTree:
    levels: tuple[Level, ...]
    async def scope(self, session: AsyncSession, kind: str, id: object) -> Scope: ...
```

- `scope(session, "environment", env_id)` reads the environment row for its project id, then the
  project row for its org id, and returns `Scope("environment", ..., parent=Scope("project", ...,
  parent=Scope("org", ...)))`.
- A missing row raises `ScopeNotFound(LookupError)`. The Litestar `scope` callable turns it into
  `NotFoundException`. The chain is read from the database, never from the request.
- A cycle or a chain longer than the number of levels raises `ValueError`.
- An id that repeats across parents (environment `prod` in two projects) is the product's problem
  to make unique in `Level.id`; the adapter documents it.

```python
async def load_principal(
    session: AsyncSession, source: MembershipMap, subject: object,
    *, grants: frozenset[Grant] | None = None,
) -> Principal: ...

async def set_scope_setting(session: AsyncSession, name: str, scope: Scope) -> None: ...
```

- `load_principal` is `Principal(str(subject), await load_memberships(...), grants)`.
- `set_scope_setting` runs `SELECT set_config(:name, :value, true)`: PostgreSQL only, local to the
  transaction, and it binds its values, so it needs no f-string. The product calls it with
  `"crm.current_tenant_id"`. It validates `name` against `^[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$`.

Optional mixin for NEW tables:

```python
class MembershipMixin:
    user_id: Mapped[str]
    scope_kind: Mapped[str]
    scope_id: Mapped[str]
    role: Mapped[str]
```

with `MembershipMap.from_model(Model)`. No unique constraint is declared: the product owns its
migration.

### Questions for review

1. Is `MembershipMap` (column references) better than the `MembershipSource` protocol in the
   standard (`async def load(session, subject) -> Sequence[Membership]`)? The protocol is more
   general; the map covers the three products with no code.
2. Is the mixin worth shipping, with no product using it?
3. Is `ScopeTree` the right size, or should the product write its own `scope(...)` function?
4. Should `set_scope_setting` ship, given crm is the only user and it is PostgreSQL-only?
5. `scope_kind` as a constant string: does any product keep several scope kinds in ONE
   membership table?

## Outcome (2026-12-12)

Fable cut the draft to `MembershipMap` and `load_principal`: no scope tree (paas has no environment table; crm and accounting have one level), no session hook (it must run on the handler's session, not the guard's), no mixin (no user), no `Enum` branch. Built as described on docs/sqlalchemy.md. Tests use SQLite. On 12-12-2026 `load_principal` (UUID subject) and the `set_config(..., true)` recipe were run on PostgreSQL 18 with psycopg 3 and row-level security. One fix: after the transaction ends the setting reads as an empty string, so the policy needs `nullif(..., '')` before the `uuid` cast (now in docs/sqlalchemy.md).
