---
title: Build the SQLAlchemy adapter (MembershipSource, optional mixin, loader, session hook)
status: open
area: core
owner: null
filed: 2026-12-11
scope: M
verify: test
---

Source: `ACCESS-CONTROL-STANDARD.md`, section "Library".

## Done

- Extra `scoped-authz[sqlalchemy]`.
- `MembershipSource` protocol, an optional declarative mixin (`user_id`, scope kind and id, `role`), an async loader that returns a `Principal`, and an optional session hook (crm sets `crm.current_tenant_id`).
- This adapter is the only place that builds `Scope.parent`. It calls `str()` on every id.
- No migrations and no fixed table.

