---
title: ACCESS-CONTROL-STANDARD.md Vocabulary block does not match the built core
status: open
area: docs
owner: null
filed: 2026-12-11
scope: XS
verify: inspect
---

The block in the parent `projects/ACCESS-CONTROL-STANDARD.md` is out of date.

## Done

- `Grant` has `scope` and `capabilities`. It has no `environment`.
- `Principal` has `subject`, `memberships` and `grants`.
- The page no longer says paas `CurrentUser.can` narrows by role. A paas token is limited by its owner's role only after the paas fix.
- The working name `authz` is `scoped-authz`.

