"""Tests for the pure defusedxml Event Log normaliser."""

from uuid import UUID

import pytest

from threatlens_agent.models import Category, CommandLineMode
from threatlens_agent.normalize import compute_log_event_id, normalize_xml


def _wrap_event(
    *,
    event_id: int,
    record_id: int,
    system_time: str = "2026-12-26T09:41:07.1234560Z",
    provider: str = "Microsoft-Windows-Security-Auditing",
    channel: str = "Security",
    event_data: str = "",
    user_data: str = "",
) -> str:
    body = ""
    if event_data:
        body += f"<EventData>{event_data}</EventData>"
    if user_data:
        body += f"<UserData>{user_data}</UserData>"
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        f'<Provider Name="{provider}"/>'
        f"<EventID>{event_id}</EventID>"
        f'<TimeCreated SystemTime="{system_time}"/>'
        f"<EventRecordID>{record_id}</EventRecordID>"
        f"<Channel>{channel}</Channel>"
        "</System>"
        f"{body}"
        "</Event>"
    )


def test_uuidv5_matches_golden_readme(device_id: UUID, hash_key: bytes) -> None:
    xml = _wrap_event(
        event_id=4624,
        record_id=41001,
        system_time="2026-12-26T09:41:07.1234560Z",
        event_data=(
            '<Data Name="TargetUserName">alice</Data>'
            '<Data Name="TargetDomainName">DESKTOP-01</Data>'
            '<Data Name="TargetUserSid">S-1-5-21-1004336348-1177238915-682003330-1001</Data>'
            '<Data Name="TargetLogonId">0x3e7a1</Data>'
            '<Data Name="LogonType">2</Data>'
            '<Data Name="IpAddress">-</Data>'
            '<Data Name="IpPort">-</Data>'
        ),
    )
    ev = normalize_xml(xml, device_id=device_id, channel="Security", hash_secret=hash_key)
    assert ev is not None
    expected = compute_log_event_id(
        device_id, "Security", 41001, "2026-12-26T09:41:07.1234560Z", "4624"
    )
    assert ev.event_id == expected
    assert ev.src is None  # "-" normalized to null/omitted


def test_4624_drops_logon_type_5(device_id: UUID, hash_key: bytes) -> None:
    xml = _wrap_event(
        event_id=4624,
        record_id=41002,
        event_data='<Data Name="TargetUserName">SYSTEM</Data><Data Name="LogonType">5</Data>',
    )
    assert normalize_xml(xml, device_id=device_id, channel="Security", hash_secret=hash_key) is None


def test_4625_hashes_unknown_user_for_0xc0000064(device_id: UUID, hash_key: bytes) -> None:
    xml = _wrap_event(
        event_id=4625,
        record_id=41004,
        event_data=(
            '<Data Name="TargetUserName">MySecretTypedAsUser!</Data>'
            '<Data Name="TargetDomainName">DESKTOP-01</Data>'
            '<Data Name="LogonType">3</Data>'
            '<Data Name="Status">0xC000006D</Data>'
            '<Data Name="SubStatus">0xC0000064</Data>'
            '<Data Name="IpAddress">192.0.2.44</Data>'
            '<Data Name="IpPort">50122</Data>'
        ),
    )
    ev = normalize_xml(xml, device_id=device_id, channel="Security", hash_secret=hash_key)
    assert ev is not None
    assert ev.target_user is not None
    assert ev.target_user.name is not None
    assert ev.target_user.name.startswith("hash:")
    assert "MySecretTypedAsUser!" not in ev.model_dump_json()

    # Different per-device key produces a different hash.
    ev2 = normalize_xml(xml, device_id=device_id, channel="Security", hash_secret=b"x" * 32)
    assert ev2 is not None and ev2.target_user is not None
    assert ev2.target_user.name != ev.target_user.name


def test_4672_drops_system_and_maps_subject_to_target_user(
    device_id: UUID, hash_key: bytes
) -> None:
    sys_xml = _wrap_event(
        event_id=4672,
        record_id=41005,
        event_data=(
            '<Data Name="SubjectUserSid">S-1-5-18</Data><Data Name="SubjectUserName">SYSTEM</Data>'
        ),
    )
    assert (
        normalize_xml(sys_xml, device_id=device_id, channel="Security", hash_secret=hash_key)
        is None
    )

    user_xml = _wrap_event(
        event_id=4672,
        record_id=41006,
        event_data=(
            '<Data Name="SubjectUserSid">S-1-5-21-1-2-3-1001</Data>'
            '<Data Name="SubjectUserName">alice</Data>'
            '<Data Name="SubjectDomainName">DESKTOP-01</Data>'
            '<Data Name="SubjectLogonId">0x3e7a1</Data>'
        ),
    )
    ev = normalize_xml(user_xml, device_id=device_id, channel="Security", hash_secret=hash_key)
    assert ev is not None
    assert ev.category == Category.AUTHENTICATION
    assert ev.action == "privileged_logon"
    assert ev.target_user is not None
    assert ev.target_user.name == "alice"
    assert ev.actor is None


def test_4688_parent_pid_and_encoded_command_discarded(device_id: UUID, hash_key: bytes) -> None:
    secret_b64 = "RwBlAHQALQBQAHIAbwBjAGUAcwBzACAAUwBlAGMAcgBlAHQAUABhAHkAbABvAGEAZAA="
    xml = _wrap_event(
        event_id=4688,
        record_id=41008,
        event_data=(
            '<Data Name="SubjectUserName">alice</Data>'
            '<Data Name="SubjectDomainName">DESKTOP-01</Data>'
            '<Data Name="SubjectUserSid">S-1-5-21-1-2-3-1001</Data>'
            '<Data Name="SubjectLogonId">0x3e7a1</Data>'
            '<Data Name="ProcessId">0x1018</Data>'
            '<Data Name="NewProcessId">0x1860</Data>'
            '<Data Name="NewProcessName">'
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
            "</Data>"
            r'<Data Name="ParentProcessName">C:\Windows\explorer.exe</Data>'
            f'<Data Name="CommandLine">powershell.exe -NoP -EncodedCommand {secret_b64}</Data>'
        ),
    )
    ev_none = normalize_xml(
        xml,
        device_id=device_id,
        channel="Security",
        hash_secret=hash_key,
        command_line_mode=CommandLineMode.NONE,
    )
    assert ev_none is not None and ev_none.process is not None
    assert ev_none.process.pid == 0x1860
    assert ev_none.process.parent is not None
    assert ev_none.process.parent.pid == 0x1018
    assert ev_none.process.encoded_command is True
    assert ev_none.process.command_line is None
    assert secret_b64 not in ev_none.model_dump_json()

    ev_redacted = normalize_xml(
        xml,
        device_id=device_id,
        channel="Security",
        hash_secret=hash_key,
        command_line_mode=CommandLineMode.REDACTED,
    )
    assert ev_redacted is not None and ev_redacted.process is not None
    assert ev_redacted.process.encoded_command is True
    assert ev_redacted.process.command_line is None
    assert secret_b64 not in ev_redacted.model_dump_json()


def test_1102_and_104_read_user_data(device_id: UUID, hash_key: bytes) -> None:
    xml_1102 = _wrap_event(
        event_id=1102,
        record_id=41016,
        provider="Microsoft-Windows-Eventlog",
        channel="Security",
        user_data=(
            '<LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">'
            "<SubjectUserSid>S-1-5-21-1-2-3-1001</SubjectUserSid>"
            "<SubjectUserName>alice</SubjectUserName>"
            "<SubjectDomainName>DESKTOP-01</SubjectDomainName>"
            "<SubjectLogonId>0x3e7a1</SubjectLogonId>"
            "</LogFileCleared>"
        ),
    )
    ev = normalize_xml(xml_1102, device_id=device_id, channel="Security", hash_secret=hash_key)
    assert ev is not None
    assert ev.category == Category.AUDIT_LOG
    assert ev.action == "log_cleared"
    assert ev.actor is not None
    assert ev.actor.name == "alice"
    assert ev.actor.logon_id == "0x3e7a1"

    xml_104 = _wrap_event(
        event_id=104,
        record_id=41017,
        provider="Microsoft-Windows-Eventlog",
        channel="System",
        user_data=(
            "<LogFileCleared>"
            "<SubjectUserName>alice</SubjectUserName>"
            "<SubjectDomainName>DESKTOP-01</SubjectDomainName>"
            "</LogFileCleared>"
        ),
    )
    ev104 = normalize_xml(xml_104, device_id=device_id, channel="System", hash_secret=hash_key)
    assert ev104 is not None
    assert ev104.actor is not None and ev104.actor.name == "alice"


def test_4698_keeps_executable_only_and_7045_redacts_service_path(
    device_id: UUID, hash_key: bytes
) -> None:
    task_content = (
        "&lt;Task&gt;&lt;Actions&gt;&lt;Exec&gt;"
        "&lt;Command&gt;&quot;C:\\Users\\Public\\tlupdater.exe&quot; "
        "--token supersecret123&lt;/Command&gt;"
        "&lt;/Exec&gt;&lt;/Actions&gt;&lt;/Task&gt;"
    )
    xml_4698 = _wrap_event(
        event_id=4698,
        record_id=41012,
        event_data=(
            '<Data Name="SubjectUserName">alice</Data>'
            '<Data Name="SubjectLogonId">0x3e7a1</Data>'
            '<Data Name="TaskName">\\TLUpdater</Data>'
            f'<Data Name="TaskContent">{task_content}</Data>'
        ),
    )
    ev_task = normalize_xml(xml_4698, device_id=device_id, channel="Security", hash_secret=hash_key)
    assert ev_task is not None and ev_task.task is not None
    assert ev_task.task.name == "\\TLUpdater"
    assert ev_task.task.command == r"C:\Users\Public\tlupdater.exe"
    assert "supersecret123" not in ev_task.model_dump_json()

    xml_7045 = _wrap_event(
        event_id=7045,
        record_id=41011,
        provider="Service Control Manager",
        channel="System",
        event_data=(
            '<Data Name="ServiceName">TLUpdater</Data>'
            '<Data Name="ImagePath">C:\\Users\\Public\\tlupdater.exe --api-key=secret999</Data>'
            '<Data Name="StartType">auto start</Data>'
            '<Data Name="AccountName">LocalSystem</Data>'
        ),
    )
    ev_svc = normalize_xml(xml_7045, device_id=device_id, channel="System", hash_secret=hash_key)
    assert ev_svc is not None and ev_svc.service is not None
    assert ev_svc.service.path == r"C:\Users\Public\tlupdater.exe"
    assert "secret999" not in ev_svc.model_dump_json()


def test_defender_and_4719_4720_4732(device_id: UUID, hash_key: bytes) -> None:
    xml_5001 = _wrap_event(
        event_id=5001,
        record_id=41018,
        provider="Microsoft-Windows-Windows Defender",
        channel="Microsoft-Windows-Windows Defender/Operational",
    )
    ev_def = normalize_xml(xml_5001, device_id=device_id, hash_secret=hash_key)
    assert ev_def is not None and ev_def.control is not None
    assert ev_def.action == "protection_disabled"
    assert ev_def.control.setting == "real_time_protection"

    xml_4732 = _wrap_event(
        event_id=4732,
        record_id=41015,
        event_data=(
            '<Data Name="SubjectUserName">alice</Data>'
            '<Data Name="MemberSid">S-1-5-21-1-2-3-1105</Data>'
            '<Data Name="TargetUserName">Administrators</Data>'
            '<Data Name="TargetSid">S-1-5-32-544</Data>'
        ),
    )
    ev_grp = normalize_xml(xml_4732, device_id=device_id, hash_secret=hash_key)
    assert ev_grp is not None and ev_grp.group is not None
    assert ev_grp.group.sid == "S-1-5-32-544"

    xml_4719 = _wrap_event(
        event_id=4719,
        record_id=41013,
        event_data=(
            '<Data Name="SubjectUserName">alice</Data>'
            '<Data Name="SubcategoryGuid">{0CCE9215-69AE-11D9-BED3-505054503030}</Data>'
            '<Data Name="AuditPolicyChanges">Success removed</Data>'
        ),
    )
    ev_pol = normalize_xml(xml_4719, device_id=device_id, hash_secret=hash_key)
    assert ev_pol is not None and ev_pol.control is not None
    assert ev_pol.action == "audit_policy_changed"


@pytest.mark.parametrize(
    "bad_xml",
    [
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Event>&xxe;</Event>',
        "<Event><System><EventID>4624",
        "<Event><EventData/></Event>",
    ],
)
def test_rejects_doctype_and_malformed_xml(bad_xml: str, device_id: UUID, hash_key: bytes) -> None:
    with pytest.raises(ValueError):
        normalize_xml(bad_xml, device_id=device_id, channel="Security", hash_secret=hash_key)
