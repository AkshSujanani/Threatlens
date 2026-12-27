"""Settings from the environment, `/run/secrets` files (containers) or `backend/.env` (local).

Environment variables win over `.env`, which wins over secret files. Field names are the variable
and file names: `JWT_SECRET` or `/run/secrets/jwt_secret`.
"""

import re
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict
from sqlalchemy import make_url

SECRETS_DIR = Path("/run/secrets")
ENV_FILE = Path(__file__).resolve().parents[2] / ".env"
MIN_JWT_SECRET_BYTES = 32

# Loopback, throwaway development database. Deployments always set DATABASE_URL.
DEV_DATABASE_URL = "postgresql+psycopg://postgres@127.0.0.1:55418/tl_test"

_ORIGIN = re.compile(r"https?://[a-z0-9.\-\[\]:]+")


class _FromEnvironment(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=ENV_FILE,
        # pydantic-settings warns when the directory is missing, as it is outside containers.
        secrets_dir=SECRETS_DIR if SECRETS_DIR.is_dir() else None,
        env_ignore_empty=True,
        extra="ignore",
        hide_input_in_errors=True,  # a rejected secret must not appear in the start-up error
    )


class DatabaseSettings(_FromEnvironment):
    """Separate from `Settings`, so migrations and the worker need no JWT secret."""

    database_url: str = DEV_DATABASE_URL
    db_password: SecretStr | None = None  # kept out of the URL so that it can be a secret file

    def url(self) -> str:
        url = make_url(self.database_url)
        if self.db_password is not None:
            url = url.set(password=self.db_password.get_secret_value())
        return url.render_as_string(hide_password=False)


class AppDatabasePassword(_FromEnvironment):
    """Read only by `app.cli set-app-db-password`, which runs as the table owner."""

    app_db_password: SecretStr


class Settings(_FromEnvironment):
    jwt_secret: SecretStr
    # Browser origins that may call unsafe routes. The defaults are Vite's dev and preview servers.
    allowed_origins: Annotated[frozenset[str], NoDecode] = frozenset(
        {"http://localhost:5173", "http://localhost:4173"}
    )
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    @field_validator("jwt_secret")
    @classmethod
    def _check_length(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value().encode()) < MIN_JWT_SECRET_BYTES:
            raise ValueError(
                f"must be at least {MIN_JWT_SECRET_BYTES} bytes; create one with "
                "`openssl rand -hex 32`"
            )
        return value

    @field_validator("allowed_origins", mode="before")
    @classmethod
    def _split(cls, value: Any) -> Any:
        if isinstance(value, str):
            return frozenset(part.strip() for part in value.split(",") if part.strip())
        return value

    @field_validator("allowed_origins")
    @classmethod
    def _check_origins(cls, value: frozenset[str]) -> frozenset[str]:
        if not value:
            raise ValueError("list at least one origin")
        for origin in value:
            if not _ORIGIN.fullmatch(origin):
                raise ValueError(
                    f"{origin!r} is not an origin; write it as https://host[:port] in lower case"
                )
        return value


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Read on first use and checked at start-up by `core.setup.lifespan`."""
    return Settings()
