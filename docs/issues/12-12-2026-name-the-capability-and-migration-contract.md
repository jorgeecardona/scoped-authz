---
title: Name the capability in the 403, and document the migration behaviours
status: done
area: docs
owner: null
filed: 2026-12-12
fixed_in: pending
scope: S
verify: test
---

GitLab issues #5 and #7, filed by the migration plan. Needs: SA-15, SA-16. Tests:
`tests/test_contract.py`.

## Done

- The guard's 403 body is `requires '<capability>'`. The 404 body names nothing.
  `raise_for(decision, detail=...)` sets the text.
- `docs/litestar.md` lists the behaviours found while migrating, each run by a test, and a recipe
  for one session per request.
- `capabilities_at` is in the changelog.
