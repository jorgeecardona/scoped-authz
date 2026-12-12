---
title: A role on one tenant's project also matches the same project id in another tenant
status: done
area: core
owner: null
fixed_in: pending
filed: 2026-12-12
scope: S
verify: test
---

Need: SA-11 in `product/needs/core.yaml`. Tests: `tests/test_tenants.py`, `tests/test_model_tenants.py`.

## MEASURED

- `Scope` equality is `(kind, id)` and leaves out `parent`. Alice owns `Scope("project", "web")`
  under tenant A. The check for `Scope("project", "web")` under tenant B answers `ALLOWED`.
- A role held on the tenant itself does not leak: the tenant ids differ, so it stays
  `OUT_OF_SCOPE` for the other tenant's projects.
- The docs already say `id` must be unique within its `kind`. Any product that reuses a project
  id across tenants breaks that rule without a warning.

- Model check with musil (`tests/test_model_tenants.py`, runs the real `Policy`, 2 tenants, 2
  project ids): raw project ids leak. Shortest failing run, 3 actions: create `A/web`, create
  `B/web`, hold a role on `A/web`. Two ways avoid it, both pass the same check: put the tenant in
  the id (`"A/web"`), or keep ids unique across tenants (the documented rule).

## INFERRED

- Fable review (12-12-2026): a tenant is already a root scope kind, so no `Scope.tenant` field is
  needed. If a product's ids are row ids (unique), a docs fix is enough.
- If not, add one neutral optional field that is part of equality. Not designed.

## Done

- Decide: docs fix only (say "put the tenant in the id" in the `Scope` docstring and the docs), or a field in the identity of `Scope`.
- Remove the two `xfail` marks in `tests/test_tenants.py` and add the proof to SA-11.

## Outcome

Jorge chose the docs-only fix (12-12-2026). The `Scope` docstring and the README Limits now say to put the tenant in the id. The strict xfail marks are replaced by tests of that convention, and SA-11 has its proofs.
