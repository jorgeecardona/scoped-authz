"""Access-control core: who may do what, where.

No web framework, no database, no I/O, no operator concept.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from enum import Enum, StrEnum


@dataclass(frozen=True, slots=True)
class Scope:
    """A place where a role can be held: a tenant, org, project, environment or one resource.

    Identity is ``(kind, id)``, so ``id`` must be unique within its ``kind`` across the whole
    product. Use ``"p1/prod"`` or the row id for an environment, never just ``"prod"``.

    When two tenants can each have a project with the same id, put the tenant in the id, for
    example ``"acme/web"``. Without it, a role on one tenant's ``"web"`` also matches the other
    tenant's ``"web"``. A role held on the tenant itself never crosses tenants.

    ``parent`` is a fact the adapter reads from the database, never from the request. It is left
    out of equality, so a stored ``Scope("project", "p1")`` matches the same project built with
    its full chain.

    Raises:
        TypeError: If ``id`` is not a ``str``. Convert int and UUID ids with ``str()``.
    """

    kind: str
    id: str
    parent: Scope | None = field(default=None, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.id, str):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError(f"Scope.id must be a str, got {type(self.id).__name__}")

    def chain(self) -> Iterator[Scope]:
        """Yield this scope, then its parent, up to the root."""
        node: Scope | None = self
        while node is not None:
            yield node
            node = node.parent


@dataclass(frozen=True, slots=True)
class Membership:
    """``user_id`` holds ``role`` at ``scope``. The role applies to every descendant of ``scope``.

    ``role`` is a plain ``str``, not your enum: an unknown value read from a row must deny, not
    raise.
    """

    user_id: str
    scope: Scope
    role: str


@dataclass(frozen=True, slots=True)
class Grant:
    """A token pin: at ``scope`` and below, the token may use at most ``capabilities``."""

    scope: Scope
    capabilities: frozenset[str]


@dataclass(frozen=True, slots=True)
class Principal:
    """Whoever acts: a person, a service account, or a token or agent acting as one of them.

    ``subject`` is the id the memberships are stored under. A service account is a subject with
    its own membership rows.

    ``grants`` has no default. Write ``None`` for not pinned (a browser session). Write a
    frozenset for pinned. An empty frozenset grants nothing. Grants only narrow: they never add a
    capability the roles lack.

    Raises:
        ValueError: If a membership belongs to another subject.
    """

    subject: str
    memberships: frozenset[Membership]
    grants: frozenset[Grant] | None

    def __post_init__(self) -> None:
        if any(m.user_id != self.subject for m in self.memberships):
            raise ValueError("every Membership must belong to the Principal's subject")


class Decision(Enum):
    """The result of ``Policy.decide``. The adapter picks the HTTP status."""

    ALLOWED = "allowed"
    # No membership covers the scope, or the token is pinned elsewhere.
    OUT_OF_SCOPE = "out_of_scope"
    # A member, but neither the roles nor the token carry the capability.
    MISSING_CAPABILITY = "missing_capability"


class Policy[R: StrEnum, C: StrEnum]:
    """The static map from role to capabilities, and the rule that applies it to a scope.

    Roles held on the scope and its ancestors add up (union). A role held lower never removes a
    right held higher. An unknown role has no capabilities.

    Args:
        role_capabilities: Your role enum mapped to your capability enum, written in code.
    """

    def __init__(self, role_capabilities: Mapping[R, frozenset[C]]) -> None:
        # StrEnum members hash like their value, so a plain str from a row finds its entry.
        self._by_role: dict[str, frozenset[C]] = {
            str(role): caps for role, caps in role_capabilities.items()
        }

    @property
    def roles(self) -> frozenset[str]:
        """Every role name in the map."""
        return frozenset(self._by_role)

    @property
    def capabilities(self) -> frozenset[C]:
        """Every capability that at least one role holds."""
        return frozenset[C]().union(*self._by_role.values())

    def roles_with(self, capability: C) -> frozenset[str]:
        """Return the roles that hold ``capability``. Empty when no role does."""
        return frozenset(role for role, caps in self._by_role.items() if capability in caps)

    def capabilities_at(self, principal: Principal, scope: Scope) -> frozenset[C]:
        """Return the capabilities ``principal`` has at ``scope``: roles, narrowed by grants."""
        return self._caps(principal, set(scope.chain()))

    def decide(self, principal: Principal, capability: C, scope: Scope) -> Decision:
        """Return ``ALLOWED``, or the reason it is not. Deny by default."""
        chain = set(scope.chain())
        if not any(m.scope in chain for m in principal.memberships):
            return Decision.OUT_OF_SCOPE
        if principal.grants is not None and not any(g.scope in chain for g in principal.grants):
            return Decision.OUT_OF_SCOPE
        if capability in self._caps(principal, chain):
            return Decision.ALLOWED
        return Decision.MISSING_CAPABILITY

    def allowed(self, principal: Principal, capability: C, scope: Scope) -> bool:
        """Return True only when ``decide`` returns ``ALLOWED``."""
        return self.decide(principal, capability, scope) is Decision.ALLOWED

    def _caps(self, principal: Principal, chain: set[Scope]) -> frozenset[C]:
        roles = {m.role for m in principal.memberships if m.scope in chain}
        caps = frozenset[C]().union(*(self._by_role.get(r, frozenset()) for r in roles))
        if principal.grants is None:
            return caps
        pinned = frozenset[str]().union(
            *(g.capabilities for g in principal.grants if g.scope in chain)
        )
        return frozenset(c for c in caps if c in pinned)
