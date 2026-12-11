---
title: Publish scoped-authz: GitLab repo, PyPI name, trusted publisher, mirror
status: open
area: ci
owner: null
filed: 2026-12-11
scope: S
verify: probe
---

Only Jorge decides when to reserve the PyPI name `scoped-authz` (free on 2026-12-11).

## Done

- GitLab repo `cardona-oss/scoped-authz` exists (private, created 2026-12-11) and `main` is pushed. Make it public when Jorge says.
- CI variable `PUBLISH_TO_PYPI=true` is set (not yet), so `main` runs `:release`. Until then `main` runs `:ci` only; the `:release` job failed with HTTP 422 on the first push because no trusted publisher exists.
- PyPI pending publisher is registered (2026-12-11: GitLab `cardona-oss/scoped-authz`, `.gitlab-ci.yml`, environment `pypi`). It does not reserve the name: the name is taken by the first release.
- First release: Jorge sets `PUBLISH_TO_PYPI=true`, then the next push to `main` publishes. Then add the PyPI and Python versions badges to the README.
- `mkdocs-llmstxt` is in the `docs` extra and `mkdocs.yml` has the `llmstxt` block (copy musil's).
- `sh scripts/mirror-to-github.sh scoped-authz` has run.

