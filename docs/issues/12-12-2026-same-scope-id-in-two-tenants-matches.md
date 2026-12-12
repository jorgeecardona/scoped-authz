---
title: A role on one tenant's project also matches the same project id in another tenant
status: open
area: core
owner: null
filed: 2026-12-12
scope: S
verify: test
---

Need: SA-11 in `product/needs/core.yaml`. Test: `tests/test_tenants.py` (two strict xfail marks).

## MEASURED

- `Scope` equality is `(kind, id)` and leaves out `parent`. Alice owns `Scope("project", "web")`
  under tenant A. The check for `Scope("project", "web")` under tenant B answers `ALLOWED`.
- A role held on the tenant itself does not leak: the tenant ids differ, so it stays
  `OUT_OF_SCOPE` for the other tenant's projects.
- The docs already say `id` must be unique within its `kind`. Any product that reuses a project
  id across tenants breaks that rule without a warning.

## INFERRED

- Fable review (12-12-2026): a tenant is already a root scope kind, so no `Scope.tenant` field is
  needed. If a product's ids are row ids (unique), a docs fix is enough.
- If not, add one neutral optional field that is part of equality. Not designed.

## Done

- Decide: docs fix only, or a field in the identity of `Scope`.
- Remove the two `xfail` marks in `tests/test_tenants.py` and add the proof to SA-11.
