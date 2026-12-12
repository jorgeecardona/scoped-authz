# Roles at run time

Use this page only when your customers must add or change roles without a deploy. If your roles
are fixed, write them in code and skip this page.

Capabilities stay a `StrEnum` in your code. Only role names, and which capabilities each role
holds, come from data. The library stores nothing and caches nothing.

## Build a policy from rows

```python
from enum import StrEnum

from scoped_authz.dynamic import policy_from_data


class Cap(StrEnum):
    READ = "read"
    DELETE = "delete"


rows = {"editor": ["read", "delete"], "reader": ["read"]}  # loaded from your database
policy = policy_from_data(Cap, rows)
print(sorted(policy.roles), sorted(policy.roles_with(Cap.DELETE)))
```

Output:

```text
['editor', 'reader'] ['editor']
```

- A capability name that `Cap` does not have raises `ValueError` when you build the policy. The
  message lists every bad entry. It is not ignored.
- The rules are the same as for a static policy: roles on the scope chain add up, an unknown role
  holds nothing, deny by default.

## With the Litestar adapter

Give `Authz` a function in place of a `Policy`. It runs once per gated request and returns the
policy for that request, for example the one of the caller's tenant.

```python
async def policy_for(connection: ASGIConnection) -> Policy[str, Cap]:
    return policy_from_data(Cap, await load_roles(connection))


authz = Authz(policy_for, principal, scope)
```

- A role edited by a customer applies to the next request, as long as `load_roles` reads fresh
  data. Cache it yourself if the cost matters, and decide when the cache ends.
- `assert_routes` still runs. It skips one check: that each declared capability is held by some
  role, because the roles are not known at boot.
- You lose what pyright checked: a role name is a plain `str`, and a typo in the data is a role
  that holds nothing.

## What this is not

It is not a policy language and not a store. There is no editing API, no audit log and no
inheritance between roles. If you need those, use Casbin, OpenFGA, SpiceDB or Permify.
