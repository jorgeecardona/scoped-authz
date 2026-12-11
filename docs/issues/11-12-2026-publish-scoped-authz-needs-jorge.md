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

- GitLab repo `cardona-oss/scoped-authz` exists and `main` is pushed.
- PyPI trusted publisher is set. Then add the PyPI and Python versions badges to the README.
- `mkdocs-llmstxt` is in the `docs` extra and `mkdocs.yml` has the `llmstxt` block (copy musil's).
- `sh scripts/mirror-to-github.sh scoped-authz` has run.

