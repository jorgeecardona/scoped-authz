---
title: Shadow mode, and check_reads for GET routes
status: done
area: core
owner: null
filed: 2026-12-12
fixed_in: 057b3b0
scope: M
verify: test
---

GitLab issues #3 and #6, filed by the migration plan. Needs: SA-17, SA-18. Tests:
`tests/test_litestar_shadow.py`, `tests/test_litestar_reads.py`.

## Done

- `authz.shadow(target, on_deny)`: never refuses. A shadow guard installed before the live guard
  fails loudly (500) so it cannot log nothing for a week.
- `assert_routes(app, check_reads=True)`: a GET with no declaration fails. Routes that Litestar
  adds itself are skipped.
