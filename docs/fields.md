# Fields

Use this page when different roles may see different fields of one record, or one field in a
reduced form. If every caller who may read a record sees all of it, skip this page.

`Policy` answers whether you may act. `FieldPolicy` answers what you see of a record once you may.
It is a separate type, keyed by capability.

## Example

```python
from enum import StrEnum

from scoped_authz import Membership, Policy, Principal, Scope
from scoped_authz.fields import FieldPolicy, FieldRule


class Role(StrEnum):
    OWNER = "owner"
    COORDINATOR = "coordinator"


class Cap(StrEnum):
    READ_NAME = "read_name"
    READ_BIRTHDATE = "read_birthdate"
    READ_BIRTHDATE_MONTH = "read_birthdate_month"


policy = Policy(
    {
        Role.OWNER: frozenset(Cap),
        Role.COORDINATOR: frozenset({Cap.READ_NAME, Cap.READ_BIRTHDATE_MONTH}),
    }
)
fields = FieldPolicy(
    {
        "person": {
            "name": FieldRule(Cap.READ_NAME),
            "birthdate": FieldRule(Cap.READ_BIRTHDATE, reduced=Cap.READ_BIRTHDATE_MONTH),
        }
    }
)

org = Scope("org", "o1")
for role in Role:
    who = Principal("u", frozenset({Membership("u", org, role)}), grants=None)
    levels = fields.levels(policy.capabilities_at(who, org), "person")
    print(role.value, {name: level.value for name, level in levels.items()})
```

Output:

```text
owner {'name': 'full', 'birthdate': 'full'}
coordinator {'name': 'full', 'birthdate': 'reduced'}
```

## Rules

- A level is `FULL`, `REDUCED` or `HIDDEN`. You cut the value yourself: the library does not know
  what "reduced" means for a date or a name.
- A reduced form is a capability of its own, such as `READ_BIRTHDATE_MONTH`. A role holds it or
  does not. There is no payload in the core model.
- A caller who holds both capabilities sees the field in full.
- A record or field with no rule is `HIDDEN`.
- Pass `policy.capabilities_at(principal, scope)` as the capabilities. A token pinned to the
  reduced capability sees the reduced form, because grants only narrow.
- `fields.capabilities()` lists every capability the rules name. Check that some role holds each
  one, as the test of this library does.
- Rules are written in code. Query filters are not covered: rewriting or refusing a filter on a
  hidden field is yours to do.
