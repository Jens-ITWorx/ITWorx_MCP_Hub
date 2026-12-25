# Native web and worker runtime

The service image starts with `python -m services.runtime`. Its secret checks and
service dispatch run before `services/runtime/native_launch.py` replaces the
process. The `native-service` build target adds the locked binary for the web and
worker services; other services keep the Python dispatch.

The worker scheduler waits 30 seconds after each completed cycle. A persistent
Python adapter (`services/runtime/native_cycle.py`) runs the same cycle as the
Python worker (`services/runtime/reconcile_cycle.py`), so there is one tested
implementation. Never start a second worker against the same database.

Check health, readiness, asset and metadata responses, session cookies, OIDC
callbacks and authenticated proxy traffic before promoting a build. Multi-range
files, ETags, OpenAPI and error responses are not established as equivalent to
Starlette.

## ContextForge overlays

The generators in `scripts/contextforge_lazy_providers.py` and
`scripts/contextforge_inventory_columns.py` produce read-only overlays from the
files of the pinned ContextForge image and reject any other source version.
Check the result with `scripts/contextforge_lazy_smoke.py` in an isolated copy of
the image: no network, no production secrets and
`DATABASE_URL=sqlite:////tmp/check.db`.
