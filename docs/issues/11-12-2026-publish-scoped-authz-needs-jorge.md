---
title: Publish scoped-authz: GitLab repo, PyPI name, trusted publisher, mirror
status: done
area: ci
owner: null
filed: 2026-12-11
scope: S
verify: probe
fixed_in: 138cce9
---

Only Jorge decides when to reserve the PyPI name `scoped-authz` (free on 2026-12-11).

## Done

- GitLab repo `cardona-oss/scoped-authz` exists (public since 2026-12-11) and `main` is pushed. Pages access is `enabled`.
- CI variable `PUBLISH_TO_PYPI=true` is set, so `main` runs `:release`. Before it was set, `main` ran `:ci` only. The first push failed with HTTP 422 because no trusted publisher existed yet.
- PyPI pending publisher is registered (2026-12-11: GitLab `cardona-oss/scoped-authz`, `.gitlab-ci.yml`, environment `pypi`). It does not reserve the name: the name is taken by the first release.
- 0.1.0 is on PyPI (2026-12-11, `PUBLISH_TO_PYPI=true` set). The README has the PyPI badges.
- `mkdocs-llmstxt` is in the `docs` extra and `mkdocs.yml` has the `llmstxt` block. Done 2026-12-11.
- `sh scripts/mirror-to-github.sh scoped-authz` has run. Done 2026-12-11: github.com/jorgeecardona/scoped-authz.

