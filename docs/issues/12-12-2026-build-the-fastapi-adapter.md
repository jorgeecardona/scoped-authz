---
title: Build the FastAPI adapter after a product runs FastAPI
status: open
area: core
owner: null
filed: 2026-12-12
scope: L
verify: test
---

Source: `ACCESS-CONTROL-STANDARD.md`, section "Library": "FastAPI adapter, second, after the core API has held".

## MEASURED

- The core (0.1.0), the Litestar adapter and the SQLAlchemy adapter (0.1.3) are built and tested.
- Every product of the owner runs Litestar. No FastAPI app exists to test against.

## INFERRED

- Route introspection differs per framework, so the FastAPI adapter reads `APIRoute.dependant`
  and declares the capability with a `Depends`-style marker. Not designed.

## Done

- Extra `scoped-authz[fastapi]`.
- An example app and the same allow, deny and boot-check tests as `tests/test_litestar.py`.
- A Fable review of the API before building, as for the other two adapters.

## Not done on purpose

Nothing is built until a real FastAPI project needs it: a library with no user in this area is
the risk Fable named on 2026-12-11. Revisit when someone asks, or when a product moves to FastAPI.
