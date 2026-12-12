---
title: Per-route scope: require(Cap, scope=resolver)
status: done
area: core
owner: null
filed: 2026-12-12
fixed_in: pending
scope: S
verify: test
---

GitLab issue #8, filed by the paas migration plan. Tests: `tests/test_litestar_scope.py`.

## MEASURED

- `Authz` took one scope resolver for the whole app. A route with the org in the body had to use
  `exempt` and check by hand, so the boot check could not see it.

## Done

- `require(cap, scope=resolver)` replaces `Authz.scope` for that route.
- A viewer gets 403, an admin 201, a non-member 404. The boot check and the role table see it.
