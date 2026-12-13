---
title: A hand-written declaration passes the boot check, and a pinned token passes signed_in()
status: in-progress
area: core
owner: null
filed: 13-12-2026
fixed_in: null
scope: S
verify: test
---

From an outside review of 0.1.13 (findings 7.1 and 7.2), confirmed by running both on 0.1.13.
Needs: SA-20, SA-21. Tests: `tests/test_litestar_hardening.py`.

## MEASURED

- 7.1: `opt={"scoped_authz_require": Cap.DELETE}` or `scoped_authz_signed_in=True` gave no problem
  from `route_problems`, was listed `none`, and answered 201 to an anonymous caller. The boot check
  counted any non-`None` value. The guard counted only the right type.
- 7.2: a principal pinned to one project and `read` got 201 on a `signed_in()` POST. An empty
  `grants` set also got 201, against the docs row "404 on every route".
- A `signed_in()` handler could not get the principal the guard had loaded.

## Acceptance

- One rule decides what a declaration is, used by the guard, the boot check and
  `route_declarations`.
- A wrong-typed key is a boot problem for every method and makes the guard answer 500.
- A pinned principal gets 403 on `signed_in()` unless `allow_pinned=True`. An empty set always gets 403.
- `get_principal(connection)` works on `require` and `signed_in` routes.
