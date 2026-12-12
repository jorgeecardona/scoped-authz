---
title: A pending declaration for routes not gated yet, with a max count
status: done
area: core
owner: null
filed: 2026-12-12
fixed_in: b87a0fa
scope: S
verify: test
---

GitLab issue #2, filed by the migration plan. Need: SA-13. Tests: `tests/test_litestar_pending.py`.

## MEASURED

- A route was `require` or `exempt`. A product mid-migration wrote `exempt("UNMIGRATED: ...")` and
  counted them by reading `handler.opt["scoped_authz_exempt"]`, a private key.

## Done

- `pending(reason)`, `assert_routes(app, max_pending=N)` (default 0) and `route_declarations(app)`.
