"""Agent configuration loaded via pydantic-settings and optional TOML file."""

import os
import sys
import tomllib
from pathlib import Path
from typing import Any

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from threatlens_agent.models import CommandLineMode


def default_data_dir() -> Path:
    if sys.platform == "win32":
        program_data = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
        return Path(program_data) / "ThreatLens"
    xdg_data = os.environ.get("XDG_DATA_HOME")  # type: ignore[unreachable]
    if xdg_data:
        return Path(xdg_data) / "threatlens-agent"
    return Path.home() / ".local" / "share" / "threatlens-agent"


class AgentConfig(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="THREATLENS_", extra="ignore")

    server_url: str = "https://127.0.0.1:8443"
    ca_file: Path | None = None
    allow_loopback_http: bool = False
    data_dir: Path = Field(default_factory=default_data_dir)
    command_line_mode: CommandLineMode = CommandLineMode.NONE
    batch_max_events: int = Field(default=500, ge=1, le=500)
    batch_max_bytes: int = Field(default=1_000_000, ge=1_024, le=1_000_000)
    batch_max_wait_seconds: float = Field(default=5.0, ge=0.1, le=60.0)
    outbox_max_rows: int = Field(default=100_000, ge=10)
    outbox_max_bytes: int = Field(default=100 * 1024 * 1024, ge=4096)
    heartbeat_interval_seconds: float = Field(default=60.0, ge=5.0, le=300.0)
    net_poll_interval_seconds: float = Field(default=30.0, ge=5.0, le=300.0)
    collector_backend: str = "auto"  # auto | eventlog | wevtutil

    @property
    def outbox_path(self) -> Path:
        return self.data_dir / "outbox.sqlite"

    @property
    def credential_path(self) -> Path:
        return self.data_dir / "credential.bin"

    @property
    def hash_key_path(self) -> Path:
        return self.data_dir / "user_hash_key.bin"

    @classmethod
    def from_toml(cls, path: Path, **overrides: Any) -> AgentConfig:
        data: dict[str, Any] = {}
        if path.exists():
            with path.open("rb") as fh:
                data = tomllib.load(fh)
        data.update({k: v for k, v in overrides.items() if v is not None})
        return cls(**data)
