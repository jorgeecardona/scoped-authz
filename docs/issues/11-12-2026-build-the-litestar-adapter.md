---
title: Build the Litestar adapter (require guard, AuthContext, boot check, role-by-route test generator)
status: done
area: core
owner: null
filed: 2026-12-11
scope: L
verify: test
fixed_in: a896780
---

Source: `ACCESS-CONTROL-STANDARD.md`, section "Library" (parent `projects/` folder). crm is the first consumer.

## Done

- Extra `scoped-authz[litestar]`.
- `require(Capability.X)` guard and a frozen `AuthContext` dependency.
- Startup check that fails when a mutating route declares no capability. A route can declare "no capability needed" explicitly.
- A role-by-route test generator: a table of allow or 403, built from the capability map, so a new route without a row fails.
- Verify with an example app and allow and deny tests.

## Not done on purpose

Draft the API and get a Fable review before building. Extract from paas `authz_invariants.py` and accounting `guards.py`, not from scratch.


Built 2026-12-12 from API draft 2 (Fable-reviewed). Not covered: WebSocket routes; `has_other_authority` is tested with a fake predicate only, not against paas operator routes.
