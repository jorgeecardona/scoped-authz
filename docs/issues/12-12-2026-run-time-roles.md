---
title: Roles loaded at run time (scoped_authz.dynamic)
status: done
area: core
owner: null
filed: 2026-12-12
fixed_in: pending
scope: M
verify: test
---

Need: SA-9. Tests: `tests/test_dynamic.py`, `tests/test_docs_dynamic.py`.

## Done

- `policy_from_data(Capability, rows)`: role names and sets come from data, capabilities stay a
  `StrEnum` in code, an unknown capability name raises. No storage, no cache, no editing API.
- `Authz(policy=...)` accepts a function that returns the `Policy` for each request. The boot check
  skips the one check that needs the roles.
- `Policy` and `Authz` accept `str` roles (the bound was `StrEnum`).
- README and `docs/dynamic.md` say which case the library fits.
