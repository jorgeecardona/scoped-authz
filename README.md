<h1 align="center">scoped-authz</h1>

<p align="center"><strong>Decide whether a user, or a token acting for them, may do an action in a scope: roles apply down the scope chain and tokens only narrow.</strong></p>

<p align="center">
  <a href="https://pypi.org/project/scoped-authz/"><img alt="PyPI" src="https://img.shields.io/pypi/v/scoped-authz?style=flat-square"></a>
  <a href="https://pypi.org/project/scoped-authz/"><img alt="Python versions" src="https://img.shields.io/pypi/pyversions/scoped-authz?style=flat-square"></a>
  <a href="https://cardona-oss.gitlab.io/scoped-authz/"><img alt="Docs" src="https://img.shields.io/badge/docs-cardona--oss.gitlab.io%2Fscoped--authz-blue?style=flat-square"></a>
  <a href="https://gitlab.com/cardona-oss/scoped-authz/-/pipelines"><img alt="Pipeline" src="https://img.shields.io/gitlab/pipeline-status/cardona-oss%2Fscoped-authz?branch=main&style=flat-square"></a>
  <a href="https://gitlab.com/cardona-oss/scoped-authz/-/blob/main/LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue?style=flat-square"></a>
</p>

<p align="center">
  <a href="https://cardona-oss.gitlab.io/scoped-authz/#why-scoped-authz">Why scoped-authz</a> ·
  <a href="https://cardona-oss.gitlab.io/scoped-authz/api/">API reference</a> ·
  <a href="https://gitlab.com/cardona-oss/scoped-authz/-/blob/main/CHANGELOG.md">Changelog</a>
</p>

---

## Overview

scoped-authz answers one question: may this principal use this capability in this scope? You
write the roles and capabilities as two `StrEnum`s and one static map between them. You read each
user's memberships from your own database. `Policy.allowed` returns a bool, and `Policy.decide`
returns the reason for a denial.

It has no web framework, no database and no dependencies. It does not authenticate anyone.

A role held on a scope applies to every scope below it (org, project, environment, resource).
Roles held on the chain add up. A token carries grants that can only narrow what its owner may do.
A principal with no matching membership is denied.

Status: alpha. The core, the Litestar adapter and the SQLAlchemy adapter are built.

## Install

```bash
pip install scoped-authz      # or: uv add scoped-authz
```

Standard library only. Python 3.12+.

## Quickstart

Two roles and two capabilities. Ana owns the org, Bob views it. Ana also has a token pinned to
one project and to `read`.

```python
from enum import StrEnum

from scoped_authz import Grant, Membership, Policy, Principal, Scope


class Role(StrEnum):
    OWNER = "owner"
    VIEWER = "viewer"


class Cap(StrEnum):
    READ = "read"
    DELETE_PROJECT = "project:delete"


policy = Policy(
    {
        Role.OWNER: frozenset(Cap),
        Role.VIEWER: frozenset({Cap.READ}),
    }
)

org = Scope("org", "acme")
project = Scope("project", "web", parent=org)

# Roles are read from your database. A role held on the org applies to every project below it.
ana = Principal("ana", frozenset({Membership("ana", org, "owner")}), grants=None)
bob = Principal("bob", frozenset({Membership("bob", org, "viewer")}), grants=None)

print(policy.allowed(ana, Cap.DELETE_PROJECT, project))
print(policy.allowed(bob, Cap.DELETE_PROJECT, project))

# A token for ana, pinned to the project and to "read". It can only narrow what ana may do.
token = Principal(
    "ana",
    ana.memberships,
    grants=frozenset({Grant(project, frozenset({Cap.READ}))}),
)
print(policy.allowed(token, Cap.READ, project))
print(policy.allowed(token, Cap.DELETE_PROJECT, project))
print(policy.decide(token, Cap.READ, Scope("project", "api", parent=org)))
```

Output:

```text
True
False
True
False
Decision.OUT_OF_SCOPE
```

The last line is a project the token is not pinned to. `OUT_OF_SCOPE` and `MISSING_CAPABILITY`
are different denials, so your adapter can return 404 or 403 as you decide.

## Why scoped-authz

Casbin keeps policy as strings in a file or a table, and OpenFGA, SpiceDB and Permify run as a
server. Use one of them when you need relationship graphs, or a full policy language edited at run
time.

scoped-authz keeps capabilities in code, so pyright checks them and a change shows up in a diff.
Use it when you want no extra service. Roles are in code by default.

If your customers must add or change roles without a deploy, load only the roles from data with
`scoped_authz.dynamic`. Capabilities stay in code. See [Roles at run time](dynamic.md).

## Key features

- Scope chain with a parent: a role held on an ancestor applies below it.
- Roles on the chain add up (union). A role held lower never removes a right held higher.
- Deny by default. An unknown role has no capabilities and does not raise.
- Token grants only narrow. An empty grant set grants nothing. `None` means not pinned.
- Two denial reasons: `OUT_OF_SCOPE` and `MISSING_CAPABILITY`.
- Litestar adapter: `require(Cap.X)` on a route, one guard, a boot check, a role-by-route table. See the [Litestar page](https://cardona-oss.gitlab.io/scoped-authz/litestar/).
- SQLAlchemy adapter: build a `Principal` from the membership table you already have. See the [SQLAlchemy page](https://cardona-oss.gitlab.io/scoped-authz/sqlalchemy/).
- Field levels: `FieldPolicy` says whether a role sees a field in full, reduced or not at all. See the [Fields page](https://cardona-oss.gitlab.io/scoped-authz/fields/).
- Roles from data, for customers who edit roles: `scoped_authz.dynamic`. See the [Roles at run time page](https://cardona-oss.gitlab.io/scoped-authz/dynamic/).
- Frozen dataclasses, typed API, strict pyright, no dependencies in the core.

## Limits

- No authentication, no operator concept, no permissions table. Custom roles only through
  `scoped_authz.dynamic`, with capabilities fixed in code.
- No FastAPI adapter yet.
- The caller builds `Scope.parent` from its own data. Never build it from request input.
- A `Scope` is identified by `(kind, id)`. Give an environment an id that is unique across
  projects, for example `"p1/prod"`. If two tenants can use the same project id, put the tenant in
  the id, for example `"acme/web"`.
- The API can change before 1.0.

## Links

- Documentation: <https://cardona-oss.gitlab.io/scoped-authz/>
- Repository: <https://gitlab.com/cardona-oss/scoped-authz>
- PyPI: <https://pypi.org/project/scoped-authz/>
- Changelog: [CHANGELOG.md](https://gitlab.com/cardona-oss/scoped-authz/-/blob/main/CHANGELOG.md)

## Contributing

The toolchain, the checks and the release process are in
[CONTRIBUTING.md](https://gitlab.com/cardona-oss/scoped-authz/-/blob/main/CONTRIBUTING.md).

## License

MIT © Jorge Cardona. See [LICENSE](https://gitlab.com/cardona-oss/scoped-authz/-/blob/main/LICENSE).
