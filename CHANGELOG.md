# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- A token pinned by grants now gets 403 on a `signed_in()` route (it passed before). Write `signed_in(allow_pinned=True)` to let a pinned token in. A token pinned to nothing is always refused there.
- A declaration key set by hand (`opt={"scoped_authz_require": Cap.X}`) no longer passes the boot check. It is reported as a problem, listed as `invalid` by `route_declarations`, and the guard answers 500 for the route.
- Docs: when two tenants can use the same project id, put the tenant in the scope id. A role on one tenant's project otherwise also matches the other tenant's project of that id.
- `scoped-authz[litestar]` now accepts Litestar 2.19 and newer (was 2.23). The adapter tests pass on 2.19.0 and 2.21.1.

### Added

- `get_principal(connection)` returns the `Principal` the guard loaded, on a `require` route and on a `signed_in` route.
- `scoped_authz.fields`: `FieldPolicy` and `FieldRule` say whether a role sees a field in full, reduced or not at all. A reduced form is a capability of its own. You cut the value.
- `scoped_authz.dynamic.policy_from_data(Capability, rows)`: build a `Policy` whose role names and role-to-capability sets come from data your customers edit. Capabilities stay in code, and an unknown capability name is refused. `Authz` accepts a function that returns the policy for each request.
- WebSocket routes are now checked at boot: a `@websocket` route needs a declaration, and the guard refuses the handshake for a caller without the capability.
- `authz.shadow(target_policy, on_deny)`: a guard that never refuses and tells you where a stricter policy would deny, to try it on live traffic.
- `assert_routes(app, check_reads=True)`: a GET with no declaration also stops the boot. Off by default.
- The guard's 403 names the capability (`requires 'manage_resources'`). The 404 names nothing. `raise_for(decision, detail=...)` sets the text.
- Docs: a list of behaviours to know when you migrate, and a test of the status table (anonymous 401, non-member 404, missing capability 403, token cases).
- `Policy.capabilities_at(principal, scope)` is documented: the capabilities a principal has at a scope, roles narrowed by grants.
- `signed_in()`: a route that needs a signed-in user and nothing else, for products without roles and for a caller's own account. The guard answers 401 for nobody, reads no scope and runs no policy.
- `pending(reason)` marks a route not gated yet. `assert_routes(app, max_pending=N)` fails when more than N routes are pending and lists them. `route_declarations(app)` returns what every route declares, so a test never reads `handler.opt`.
- `require(cap, scope=resolver)`: a route can find its own scope, for example an org id in the request body. The boot check and the role table still see it.
- Docs: the row-level security recipe now uses `nullif` in the policy. After a commit, PostgreSQL returns an empty string for the setting, and a plain `uuid` cast raises an error.
- SQLAlchemy adapter, extra `scoped-authz[sqlalchemy]`: `MembershipMap` and `load_principal` build a `Principal` from your own membership table.
- Litestar adapter, extra `scoped-authz[litestar]`: `require`, `exempt`, `Authz` (guard, boot check, `raise_for`), `get_auth` and `role_route_cases`.
- `Policy.roles`, `Policy.capabilities` and `Policy.roles_with`: list what a policy holds.
- `Policy.allowed` and `Policy.decide`: check a capability in a scope. Deny by default.
- `Scope` with a parent chain. A role held on a scope applies to every scope below it.
- `Grant`: a token pin that can only narrow what the roles allow.
- `Decision`: `ALLOWED`, `OUT_OF_SCOPE` or `MISSING_CAPABILITY`.
