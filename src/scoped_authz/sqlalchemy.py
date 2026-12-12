"""SQLAlchemy adapter: build a ``Principal`` from the membership table a product already has.

Install with ``pip install "scoped-authz[sqlalchemy]"``. The adapter ships no table, no mixin and
no migration: crm, accounting and paas keep their own membership tables, and this module reads
them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from sqlalchemy import select

from scoped_authz.core import Grant, Membership, Principal, Scope

if TYPE_CHECKING:
    from sqlalchemy import ColumnElement
    from sqlalchemy.ext.asyncio import AsyncSession
    from sqlalchemy.orm import InstrumentedAttribute

__all__ = ["MembershipMap", "load_principal"]


@dataclass(frozen=True, slots=True)
class MembershipMap:
    """Where a product keeps its memberships: one table of ``(user, scope id, role)``.

    Args:
        user_id: The user column, for example ``Membership.user_id``.
        scope_id: The scope column, for example ``Membership.tenant_id``.
        role: The role column. It must hold plain strings.
        scope_kind: The kind of scope the table is about: ``"tenant"``, ``"company"``, ``"org"``.
            It is a constant: one table holds one kind.
        where: An extra filter, for example ``CompanyMembership.is_active.is_(True)``. To load one
            scope only (what crm does today), filter on it here:
            ``Membership.tenant_id == tenant_id``.
    """

    user_id: InstrumentedAttribute[Any]
    scope_id: InstrumentedAttribute[Any]
    role: InstrumentedAttribute[Any]
    scope_kind: str
    where: ColumnElement[bool] | None = None


async def load_principal(
    session: AsyncSession,
    source: MembershipMap,
    subject: object,
    *,
    grants: frozenset[Grant] | None = None,
) -> Principal:
    """Return the ``Principal`` for ``subject``, with its memberships read from ``source``.

    One query: ``SELECT scope_id, role WHERE user_id = subject [AND where]``. Every id becomes a
    ``str``. The role stays a plain ``str``, so a value outside your role enum denies and does not
    raise. A membership ``Scope`` has no ``parent``: ``Scope`` equality ignores it, so it matches
    the same scope built with its full chain. The product builds the chain of the request scope.

    ``subject`` must have the Python type of the user column (``UUID`` or ``int``), not the
    ``str`` that ``Principal.subject`` holds.

    ``grants`` goes to the ``Principal`` unchanged. ``None`` means not pinned and an empty set
    grants nothing. A product that stores "no grant rows" for an unconstrained token must pass
    ``None`` for it: an empty set locks that token out.

    The query runs on every call. Call it once per request and keep the result on the
    connection scope, as the guard does for ``AuthContext``.
    """
    statement = select(source.scope_id, source.role).where(source.user_id == subject)
    if source.where is not None:
        statement = statement.where(source.where)
    rows = (await session.execute(statement)).all()
    user = str(subject)
    memberships = frozenset(
        Membership(user, Scope(source.scope_kind, str(scope_id)), str(role))
        for scope_id, role in rows
    )
    return Principal(user, memberships, grants)
