from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.core.config import DatabaseSettings, Settings, get_settings
from app.core.setup import ThreatLensApi, lifespan


def test_short_jwt_secret_stops_start_up_without_printing_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("JWT_SECRET", "hunter2-hunter2-hunter2-hunter2")  # 31 bytes
    get_settings.cache_clear()
    try:
        with (
            pytest.raises(ValidationError, match="at least 32 bytes") as error,
            TestClient(ThreatLensApi(lifespan=lifespan)),
        ):
            pass
    finally:
        get_settings.cache_clear()
    assert "hunter2" not in str(error.value)


def test_missing_jwt_secret_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("JWT_SECRET")
    with pytest.raises(ValidationError, match="jwt_secret"):
        Settings(_env_file=None)


def test_secret_files_are_read_and_trimmed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("JWT_SECRET")
    (tmp_path / "jwt_secret").write_text("s" * 32 + "\n")
    settings = Settings(_env_file=None, _secrets_dir=tmp_path)
    assert settings.jwt_secret.get_secret_value() == "s" * 32
    assert "sss" not in repr(settings)


def test_database_password_comes_from_its_own_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://tl_app@db:5432/threatlens")
    (tmp_path / "db_password").write_text("p@ss/word\n")
    settings = DatabaseSettings(_env_file=None, _secrets_dir=tmp_path)
    assert settings.url() == "postgresql+psycopg://tl_app:p%40ss%2Fword@db:5432/threatlens"


@pytest.mark.parametrize(
    "value", ["*", "https://a.example/", "a.example", "https://*.example", ","]
)
def test_bad_origins_are_rejected(value: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALLOWED_ORIGINS", value)
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_origins_are_a_comma_separated_list(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://a.example, http://localhost:5173")
    settings = Settings(_env_file=None)
    assert settings.allowed_origins == {"https://a.example", "http://localhost:5173"}
