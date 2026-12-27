"""Tests for secret scrubbing and end-to-end leak prevention."""

import json
from pathlib import Path
from uuid import UUID

import httpx2
import pytest

from threatlens_agent.models import CommandLineMode
from threatlens_agent.normalize import normalize_xml
from threatlens_agent.outbox import Outbox
from threatlens_agent.redact import (
    MAX_REDACTED_LEN,
    detect_encoded_command,
    redact_command_line,
)
from threatlens_agent.sender import AgentSender


@pytest.mark.parametrize(
    ("raw", "secret"),
    [
        ("mysql -u root -phunter2prod analytics", "hunter2prod"),
        (
            "curl -H 'Authorization: Bearer tok_supersecret987654' https://example.test",
            "tok_supersecret987654",
        ),
        ("curl https://alice:s3cr3tpw@example.test/api", "s3cr3tpw"),
        ("app.exe --api-key=ghp_1234567890abcdefghij123456", "ghp_1234567890abcdefghij123456"),
        ("app.exe --password=VerySecretPass123", "VerySecretPass123"),
        ("schtasks /create /ru admin /rp TaskPw!99 /tn X /tr cmd.exe", "TaskPw!99"),
        ("net user bob BobSecret42 /add", "BobSecret42"),
        ("powershell.exe -enc SQBFAFgAIABzAGUAYwByAGUAdAA=", "SQBFAFgAIABzAGUAYwByAGUAdAA="),
        ("tool.exe --key AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
    ],
)
def test_redact_command_line_removes_planted_secrets(raw: str, secret: str) -> None:
    cleaned = redact_command_line(raw)
    assert cleaned is not None
    assert secret not in cleaned
    assert "[REDACTED]" in cleaned


def test_redact_preserves_harmless_ssh_port_and_truncates() -> None:
    assert redact_command_line("ssh -p 22 alice@example.test") == "ssh -p 22 alice@example.test"
    long_cmd = "echo " + ("a" * 2000)
    cleaned = redact_command_line(long_cmd)
    assert cleaned is not None and len(cleaned) == MAX_REDACTED_LEN


def test_detect_encoded_command() -> None:
    assert detect_encoded_command("powershell.exe -NoP -enc SQBFAFgA") is True
    assert detect_encoded_command("powershell.exe -File C:\\Tools\\run.ps1") is False
    assert detect_encoded_command(None) is None


def test_planted_secret_never_enters_sqlite_or_http_payload(
    device_id: UUID, hash_key: bytes, tmp_path: Path
) -> None:
    planted = "ULTRA_SECRET_DO_NOT_LEAK_991122"
    xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        '<Provider Name="Microsoft-Windows-Security-Auditing"/>'
        "<EventID>4688</EventID>"
        '<TimeCreated SystemTime="2026-12-26T09:44:52.1234560Z"/>'
        "<EventRecordID>99901</EventRecordID>"
        "<Channel>Security</Channel>"
        "</System>"
        "<EventData>"
        '<Data Name="SubjectUserName">alice</Data>'
        '<Data Name="ProcessId">0x100</Data>'
        '<Data Name="NewProcessId">0x200</Data>'
        r'<Data Name="NewProcessName">C:\Tools\mysql.exe</Data>'
        f'<Data Name="CommandLine">mysql.exe -u app -p{planted} --token Bearer {planted}</Data>'
        "</EventData>"
        "</Event>"
    )

    for mode in (CommandLineMode.NONE, CommandLineMode.REDACTED):
        ev = normalize_xml(
            xml,
            device_id=device_id,
            channel="Security",
            hash_secret=hash_key,
            command_line_mode=mode,
        )
        assert ev is not None
        db_path = tmp_path / f"outbox-{mode}.sqlite"
        captured_bodies: list[bytes] = []

        def handler(
            request: httpx2.Request, _bodies: list[bytes] = captured_bodies
        ) -> httpx2.Response:
            _bodies.append(request.content)
            parsed = json.loads(request.content.decode("utf-8"))
            ids = [item["event_id"] for item in parsed["events"]]
            return httpx2.Response(200, json={"accepted": ids, "duplicates": [], "rejected": []})

        with (
            Outbox(db_path) as outbox,
            AgentSender(
                "http://127.0.0.1:8000",
                allow_loopback_http=True,
                credential="tld_cred_secret",
                transport=httpx2.MockTransport(handler),
            ) as sender,
        ):
            outbox.enqueue_with_bookmark([ev], channel="Security", bookmark_xml="<bm/>")
            assert planted.encode("utf-8") not in db_path.read_bytes()
            result = sender.send_next_batch(outbox)
            assert result.outcome == "sent"
            assert all(planted.encode("utf-8") not in body for body in captured_bodies)
