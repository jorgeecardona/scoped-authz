---
title: Field levels: show, reduce or hide a field by capability
status: done
area: core
owner: null
filed: 2026-12-12
fixed_in: 2bf8835
scope: M
verify: test
---

Needs: SA-10, SA-12. Tests: `tests/test_fields.py`, `tests/test_docs_fields.py`. Fable review
(12-12-2026): a separate type, keyed by capability not by role, returning a level. "Reduced" is a
flat capability. The caller cuts the value.

## Done

- `FieldPolicy`, `FieldRule(full, reduced=None)`, `Level` (`FULL`, `REDUCED`, `HIDDEN`).
- A field with no rule is hidden. `FieldPolicy.capabilities()` lists the capabilities the rules
  name, so a test can check that some role holds each.
- Not done, by design: cutting values, and query filters on hidden fields.
