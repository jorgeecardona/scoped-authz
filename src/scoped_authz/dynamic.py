"""Roles loaded at run time: build a ``Policy`` from data your own customers edit.

Read this before you use it. The default of this library is roles and capabilities written in code,
checked by pyright, visible in a diff. Use this module only when a customer must add or change a
role without a deploy.

Capabilities stay a ``StrEnum`` in your code. Only role names, and which capabilities each role
holds, come from data. A capability name in the data that your enum does not have is refused when
the policy is built, not ignored.

The library stores nothing and does not cache. You load the rows, call ``policy_from_data``, and
decide how long to keep the result. A policy is a plain object: build one per tenant, or one per
request.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from enum import StrEnum

from scoped_authz.core import Policy

__all__ = ["policy_from_data"]


def policy_from_data[C: StrEnum](
    capabilities: type[C], roles: Mapping[str, Iterable[str]]
) -> Policy[str, C]:
    """Return a ``Policy`` whose roles come from ``roles``: role name to capability names.

    Args:
        capabilities: Your capability ``StrEnum``. It is the only list of capabilities there is.
        roles: Role name to the capability names that role holds, as stored in your database.

    Raises:
        ValueError: If a role name is empty, or a role holds a name that ``capabilities`` does not
            have. The message lists every bad entry.
    """
    known = {str(member.value): member for member in capabilities}
    problems: list[str] = []
    built: dict[str, frozenset[C]] = {}
    for role, names in roles.items():
        if not role.strip():
            problems.append("a role has an empty name")
            continue
        held: set[C] = set()
        for name in names:
            if name in known:
                held.add(known[name])
            else:
                problems.append(f"role {role!r} holds unknown capability {name!r}")
        built[role] = frozenset(held)
    if problems:
        raise ValueError("; ".join(problems))
    return Policy(built)
