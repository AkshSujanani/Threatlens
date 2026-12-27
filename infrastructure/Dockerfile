# syntax=docker/dockerfile:1
# One image for the API, the worker, migrations and the admin commands.
# The build context is backend/ (see compose.yaml).

FROM python:3.14.11-slim-trixie AS build
COPY --from=ghcr.io/astral-sh/uv:0.14.0 /uv /usr/local/bin/uv
ENV UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1
WORKDIR /srv
# Dependencies first, so that a code change does not install them again.
COPY pyproject.toml uv.lock .python-version ./
RUN uv sync --locked --no-dev --no-install-project

FROM python:3.14.11-slim-trixie
# UID 1000 is the usual first user on a Linux host, which matters for bind-mounted secret files.
RUN groupadd --gid 1000 threatlens \
    && useradd --uid 1000 --gid 1000 --no-create-home --shell /usr/sbin/nologin threatlens
ENV PATH=/srv/.venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
WORKDIR /srv
COPY --from=build /srv/.venv ./.venv
# Owned by root, so the running process cannot change its own code.
COPY alembic.ini ./
COPY alembic ./alembic
COPY app ./app
USER threatlens
EXPOSE 8000
# Exactly one process: rate limits are counted in memory. Never add --workers.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
