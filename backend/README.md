# ThreatLens backend

FastAPI, SQLAlchemy 2.1 and PostgreSQL 18.7 on Python 3.14. Needs `uv` 0.14.

```bash
uv sync --locked
uv run alembic upgrade head        # as the role that owns the tables
uv run uvicorn app.main:app --reload   # API, loopback only
uv run ruff check . && uv run mypy app tests scripts && uv run pytest
```

`DATABASE_URL` selects the database. Without it, commands use the throwaway local database
`postgresql+psycopg://postgres@127.0.0.1:55418/tl_test`. When you work in parallel with someone
else, set it to your own database (`tl_dev_claude`, `tl_dev_codex` or `tl_dev_gemini`).

After any change to a route or schema, regenerate the contract and commit it on its own:

```bash
uv run python scripts/export_openapi.py > ../shared/openapi.json
(cd ../frontend && npm run api:gen)
```

## Frozen after Phase 0

`app/contracts/`, `app/main.py`, `app/core/permissions.py`, `alembic/versions/0001_*` and
`uv.lock`. App-wide middleware and startup checks go in `app/core/setup.py`.

Never add `from __future__ import annotations`, and never move a type used by Pydantic, FastAPI
or `Mapped[]` under `TYPE_CHECKING`: those libraries read annotations at runtime.
