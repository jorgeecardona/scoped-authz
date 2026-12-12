# SQLAlchemy adapter

Use this page to build a `Principal` from the membership table you already have. Install the
extra:

```bash
pip install "scoped-authz[sqlalchemy]"
```

The adapter reads one table of `(user, scope id, role)`. It ships no table, no mixin and no
migration. Your table keeps its name, its ids and its constraints.

## Example

```python
import asyncio
from enum import StrEnum

from sqlalchemy import Boolean, Integer, String
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from scoped_authz import Policy, Scope
from scoped_authz.sqlalchemy import MembershipMap, load_principal


class Base(DeclarativeBase):
    pass


class CompanyMembership(Base):
    __tablename__ = "company_memberships"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(Integer)
    company_id: Mapped[int] = mapped_column(Integer)
    role: Mapped[str] = mapped_column(String)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)


memberships = MembershipMap(
    user_id=CompanyMembership.user_id,
    scope_id=CompanyMembership.company_id,
    role=CompanyMembership.role,
    scope_kind="company",
    where=CompanyMembership.is_active.is_(True),
)


class Role(StrEnum):
    OWNER = "owner"
    AUDITOR = "auditor"


class Cap(StrEnum):
    READ = "read"
    WRITE = "write"


policy = Policy({Role.OWNER: frozenset(Cap), Role.AUDITOR: frozenset({Cap.READ})})


async def main() -> None:
    engine = create_async_engine("sqlite+aiosqlite://")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine, expire_on_commit=False)() as session:
        session.add_all(
            [
                CompanyMembership(user_id=1, company_id=10, role="owner"),
                CompanyMembership(user_id=1, company_id=11, role="auditor"),
                CompanyMembership(user_id=1, company_id=12, role="owner", is_active=False),
            ]
        )
        await session.commit()
        principal = await load_principal(session, memberships, 1)
    for company in ("10", "11", "12"):
        scope = Scope("company", company)
        print(company, policy.decide(principal, Cap.WRITE, scope).value)
    await engine.dispose()


asyncio.run(main())
```

Output:

```text
10 allowed
11 missing_capability
12 out_of_scope
```

## How it works

- `MembershipMap` points at the columns of your table. `scope_kind` is a constant: one table
  holds one kind of scope.
- `where` is an extra filter. Use it for a soft-delete flag, or to load one scope only:
  `where=Membership.tenant_id == tenant_id` (what crm does today).
- `load_principal` runs one query. Every id becomes a `str`. The role stays a plain `str`, so a
  value outside your role enum (paas can store `"member"`) answers 403 and does not raise.
- Pass `subject` with the Python type of the user column (`UUID` or `int`), not the `str` in
  `Principal.subject`.
- The membership `Scope` has no `parent`. Equality ignores it, so it still matches a request scope
  built with its full chain. You build that chain in your Litestar `scope` callable, from the
  database and never from the request.

## Grants

`grants` goes to the `Principal` unchanged. Map your token table to `Grant` objects yourself.

- `None` means not pinned. An empty set grants nothing.
- A token that stores "no grant rows" for "unconstrained" (paas full tokens) must pass `None`. An
  empty set locks that token out.
- If your table keeps capabilities as a comma-joined string, split it before building the `Grant`.

## With the Litestar adapter

The guard runs before dependencies, so `principal` and `scope` open their own short session. That
is one more checkout per request. Cache the `Principal` on `connection.scope` if more than one
guard needs it, as accounting does.

User-level deactivation (a disabled user, a revoked session) is authentication. The `principal`
callable returns `None` for it, and answers 401.

## Setting a row-level security variable

This is a recipe, not a function in the package. The setting must be made on the session that the
handler uses, after the guard has run, so it belongs in your session dependency. Bind the value:

```python
from sqlalchemy import text

await session.execute(
    text("SELECT set_config('crm.current_tenant_id', :tenant, true)"), {"tenant": str(tenant_id)}
)
```

`set_config(name, value, true)` is local to the current transaction, like `SET LOCAL`, and takes
bound parameters, which `SET LOCAL` does not. PostgreSQL only. Repeat it after a `commit()`: the
setting ends with the transaction.

After it ends, `current_setting('crm.current_tenant_id', true)` returns an empty string, not
`NULL`. A policy that casts it straight to `uuid` then raises an error. Wrap it in `nullif`, so the
policy matches no rows instead:

```sql
CREATE POLICY tenant_isolation ON notes
    USING (tenant_id = nullif(current_setting('crm.current_tenant_id', true), '')::uuid);
```

Checked on PostgreSQL 18 with psycopg 3: a new session sees 0 rows, 2 rows after `set_config`,
0 rows after `commit()`, and the right rows again after a second `set_config`.

To run that check yourself, start a PostgreSQL and set `SCOPED_AUTHZ_PG_URL` to a superuser URL.
The test is `tests/test_postgres.py`. It is skipped when the variable is not set.

```bash
SCOPED_AUTHZ_PG_URL=postgresql+psycopg://postgres:secret@127.0.0.1:5432/postgres uv run pytest tests/test_postgres.py
```
