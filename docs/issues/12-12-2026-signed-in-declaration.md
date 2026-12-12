---
title: signed_in(): an authentication-only declaration for products without roles
status: done
area: core
owner: null
filed: 2026-12-12
fixed_in: pending
scope: S
verify: test
---

GitLab issue #4, filed by the migration plan. Need: SA-14. Tests: `tests/test_litestar_signed_in.py`.

## MEASURED

- tyko, timbre and lingua have no roles. A one-role policy would never deny a signed-in user. They
  need the boot check, not the policy.

## Done

- `signed_in()`: 401 for nobody, no scope, no policy. `assert_routes` accepts it.
- Not done: the issue asked for it in `role_route_cases`. That table is capability by role, and
  `RouteCase.capability` is a `str`. It is in `route_declarations` as `signed_in` instead.
