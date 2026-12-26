"""Tests for enrolment consent flow, credential store permissions, CLI safety, and heartbeat."""

import stat
import sys
from pathlib import Path
from uuid import UUID

import httpx2
import pytest

from threatlens_agent.cli import build_parser, perform_enrol
from threatlens_agent.credential_store import (
    FileCredentialStore,
    InMemoryCredentialStore,
    StoredCredential,
)
from threatlens_agent.heartbeat import build_heartbeat
from threatlens_agent.models import CollectorHealth, CollectorStatus, CommandLineMode
from threatlens_agent.outbox import Outbox
from threatlens_agent.sender import AgentSender


def test_cli_has_no_insecure_flag_or_token_arg() -> None:
    parser = build_parser()
    option_strings = {opt for action in parser._actions for opt in action.option_strings}
    assert "--insecure" not in option_strings
    assert "--token" not in option_strings


def test_enrol_requires_i_agree_and_reads_hidden_prompt() -> None:
    store = InMemoryCredentialStore()
    device_id = UUID("0198f3a0-0000-7000-8000-000000000077")

    with pytest.raises(SystemExit):
        perform_enrol(
            server_url="https://tl.example",
            ca_file=None,
            allow_loopback_http=False,
            store=store,
            input_fn=lambda _p: "yes",
            getpass_fn=lambda _p: "tle_should_not_be_called",
            output_fn=lambda _m: None,
        )

    def fake_handler(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            json={
                "device_id": str(device_id),
                "kind": "endpoint",
                "credential": "tld_cred_secret_with_underscore",
            },
        )

    stored = perform_enrol(
        server_url="https://tl.example",
        ca_file=None,
        allow_loopback_http=False,
        store=store,
        input_fn=lambda _p: "I AGREE",
        getpass_fn=lambda _p: "tle_test_token_1234567890",
        output_fn=lambda _m: None,
        sender_factory=lambda *a, **kw: AgentSender(
            *a, transport=httpx2.MockTransport(fake_handler), **kw
        ),
    )
    assert stored.device_id == device_id
    assert store.load() == stored


def test_file_credential_store_permissions_and_roundtrip(tmp_path: Path) -> None:
    cred_path = tmp_path / "credential.bin"
    key_path = tmp_path / "user_hash_key.bin"
    store = FileCredentialStore(cred_path, key_path)
    cred = StoredCredential(
        device_id=UUID("0198f3a0-0000-7000-8000-000000000088"),
        kind="simulator",
        credential="tld_1_secret",
        server_url="https://tl.example",
        consent_version="1.0",
        consented_at="2026-12-26T10:00:00+00:00",
    )
    store.save(cred)
    loaded = store.load()
    assert loaded == cred
    key1 = store.load_or_create_hash_key()
    key2 = store.load_or_create_hash_key()
    assert key1 == key2 and len(key1) == 32
    if sys.platform != "win32":
        mode = stat.S_IMODE(cred_path.stat().st_mode)
        assert mode == 0o600
    store.delete()
    assert store.load() is None


def test_build_heartbeat_fields(tmp_path: Path) -> None:
    with Outbox(tmp_path / "outbox.sqlite") as outbox:
        hb = build_heartbeat(
            outbox,
            command_line_mode=CommandLineMode.NONE,
            collectors=[CollectorStatus(name="eventlog:security", health=CollectorHealth.OK)],
        )
    assert hb.command_line_mode == CommandLineMode.NONE
    assert -840 <= hb.utc_offset_minutes <= 840
    assert hb.queue_depth == 0
    assert hb.dropped_count == 0
    assert hb.rejected_count == 0
    assert hb.collectors[0].health == CollectorHealth.OK
