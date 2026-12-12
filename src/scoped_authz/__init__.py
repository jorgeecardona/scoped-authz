"""Framework-neutral access control: roles, capabilities and scopes, with grants that only narrow."""

from scoped_authz.core import Decision, Grant, Membership, Policy, Principal, Scope

__version__ = "0.1.10"  # the single source of truth; pyproject reads it via [tool.hatch.version]

__all__ = ["Decision", "Grant", "Membership", "Policy", "Principal", "Scope"]
