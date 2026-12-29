# AGENTS.md

Guidance for AI coding agents working in this repo. Humans: read README.md and CHANGELOG.md.

## Overview

scoped-authz is a framework-neutral access-control core for Python 3.12+: `Scope` with a parent
chain, `Membership`, `Grant`, `Principal`, and `Policy[Role, Capability]` with `allowed()` and
`decide()`. No dependencies. The whole core is `src/scoped_authz/core.py`.

Rules of the design (the spec is `ACCESS-CONTROL-STANDARD.md`, section "Library", in the parent
`projects/` folder):

- Deny by default. An unknown role has no capabilities and does not raise.
- Roles on the scope chain add up (union).
- Grants only narrow. `grants=None` is not pinned. An empty set grants nothing.
- No authentication, no operator concept, no custom roles, no fixed table, no migrations.
- No framework types in the core. Adapters are extras: `scoped_authz/litestar.py` and `scoped_authz/sqlalchemy.py` are built; FastAPI is not.
- The SQLAlchemy adapter is `MembershipMap` plus `load_principal` only. Fable cut the scope tree, the session hook and the mixin (2026-12-12). Do not add them back without a second user.
- `require()` and `exempt()` return `dict[str, Any]` on purpose: strict pyright rejects a typed dict spread into Litestar's decorators.
- `Scope.parent` comes from the database, never from the request. Ids are `str`.
- Keep it small. Extract from working code in paas and accounting; do not design in the abstract.

## Build

- `uv sync` installs dependencies. Toolchain (moon, uv) is pinned in `.prototools`; `proto install` brings it up.
- `make install-hooks` once, to enable the tracked git hooks.
- Product needs are in `product/needs/`. `uv run prodc lint` must pass; each need has a test proof.

## Test

- `make test` runs the suite.
- `make check` runs lint + typecheck + prose + test (the same stage CI runs via `moon run :ci`).
- Everything in `make check` must pass before you commit.
- `make prose` checks docs, comments and docstrings with `grice`. Rewrite a flagged sentence and
  keep every fact. Do not swap a word or a dash only to pass, and do not add findings to
  `grice-baseline.txt`.

## Style

- Format and autofix: `make format` (ruff, line length 100).
- Lint: `make lint`. Types: `make typecheck` (pyright strict on `src/`).
- Prefer frozen dataclasses and explicit types. Keep the public API typed (`py.typed`).

## Gotchas

- Version lives as `__version__` in `src/scoped_authz/__init__.py`; `pyproject.toml` reads it via `[tool.hatch.version]` (`version` is `dynamic`). The pre-commit hook auto-bumps it when `src/` changes. Do not edit versions by hand elsewhere.
- Record follow-ups in `docs/issues/`, not as scattered TODO comments.
