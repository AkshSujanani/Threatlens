"""Pure defusedxml normaliser mapping Windows Event Log XML into wire Event models.

Has zero Windows-only imports so it runs and is thoroughly tested on Linux.
Matches the exact recipes in `shared/examples/events/README.md` (R1-R19).
"""

import ipaddress
import ntpath
from datetime import UTC, datetime
from uuid import UUID, uuid5
from xml.etree.ElementTree import Element  # type annotations only; parsing uses defusedxml

from defusedxml import ElementTree as DefusedET
from defusedxml.common import DefusedXmlException

from threatlens_agent.models import (
    Auth,
    Category,
    CommandLineMode,
    Control,
    Endpoint,
    Event,
    Group,
    Parent,
    Process,
    Service,
    Source,
    Task,
    User,
)
from threatlens_agent.redact import (
    detect_encoded_command,
    extract_executable,
    hash_unknown_username,
    redact_command_line,
    redact_service_path,
)

# Fixed namespace from shared/examples/events/README.md:
# uuid5(NAMESPACE_DNS, "events.threatlens.invalid")
EVENT_ID_NAMESPACE = UUID("d84cbfb2-3770-54f8-89fd-b2d1fbf69df2")

UNKNOWN_USER_SUB_STATUS = "0xc0000064"
SYSTEM_SID = "S-1-5-18"
MAX_XML_BYTES = 256 * 1024

_DEFENDER_SETTING_BY_CODE: dict[str, tuple[str, str, str]] = {
    "5001": ("protection_disabled", "real_time_protection", "disabled"),
    "5010": ("protection_disabled", "spyware_protection", "disabled"),
    "5012": ("protection_disabled", "antivirus_scanning", "disabled"),
}


def compute_log_event_id(
    device_id: UUID,
    channel: str,
    record_id: int,
    system_time: str,
    code: str,
) -> UUID:
    """Deterministic UUIDv5 per shared/examples/events/README.md."""
    raw = f"{device_id}|{channel}|{record_id}|{system_time}|{code}"
    return uuid5(EVENT_ID_NAMESPACE, raw)


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    if not stripped or stripped == "-":
        return None
    return stripped


def _parse_int(value: str | None) -> int | None:
    cleaned = _clean(value)
    if cleaned is None:
        return None
    try:
        return int(cleaned, 0)
    except ValueError:
        return None


def _parse_ip(value: str | None) -> str | None:
    cleaned = _clean(value)
    if cleaned is None:
        return None
    # Strip zone index on IPv6 link-local addresses if present
    candidate = cleaned.split("%", 1)[0]
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return None
    return candidate


def _parse_windows_timestamp(system_time: str) -> datetime:
    text = system_time.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # Truncate 7-digit Windows fractional seconds (100ns ticks) to microseconds (6 digits).
    if "." in text:
        head, tail = text.split(".", 1)
        tz_idx = -1
        for sep in ("+", "-"):
            idx = tail.find(sep)
            if idx != -1 and (tz_idx == -1 or idx < tz_idx):
                tz_idx = idx
        if tz_idx == -1:
            frac = tail[:6].ljust(6, "0")
            text = f"{head}.{frac}"
        else:
            frac = tail[:tz_idx][:6].ljust(6, "0")
            tz = tail[tz_idx:]
            text = f"{head}.{frac}{tz}"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _basename(path: str | None) -> str | None:
    if not path:
        return None
    return ntpath.basename(path) or None


def _build_user(
    *,
    name: str | None = None,
    domain: str | None = None,
    sid: str | None = None,
    logon_id: str | None = None,
) -> User | None:
    user = User(name=name, domain=domain, sid=sid, logon_id=logon_id)
    if user.name is None and user.domain is None and user.sid is None and user.logon_id is None:
        return None
    return user


def _build_endpoint(ip_raw: str | None, port_raw: str | None) -> Endpoint | None:
    ip = _parse_ip(ip_raw)
    port = _parse_int(port_raw)
    if port is not None and not (0 <= port <= 65535):
        port = None
    if ip is None and port is None:
        return None
    return Endpoint(ip=ip, port=port)


def _extract_event_data(root: Element) -> dict[str, str]:
    data: dict[str, str] = {}
    for child in root:
        if _local_tag(child.tag) == "EventData":
            for item in child:
                if _local_tag(item.tag) == "Data":
                    name = item.attrib.get("Name")
                    if name:
                        data[name] = item.text or ""
    return data


def _extract_user_data(root: Element) -> dict[str, str]:
    data: dict[str, str] = {}
    for child in root:
        if _local_tag(child.tag) == "UserData":
            for container in child:
                for field in container:
                    data[_local_tag(field.tag)] = field.text or ""
    return data


def _extract_task_command(task_content_xml: str | None) -> str | None:
    if not task_content_xml:
        return None
    try:
        task_root = DefusedET.fromstring(task_content_xml.encode("utf-8"))
    except DefusedXmlException, DefusedET.ParseError, ValueError:
        return None
    for elem in task_root.iter():
        if _local_tag(elem.tag) == "Command" and elem.text:
            return extract_executable(elem.text)
    return None


def _is_system_account(sid: str | None, name: str | None) -> bool:
    if sid and sid.upper() == SYSTEM_SID:
        return True
    return bool(name and name.upper() == "SYSTEM")


def normalize_xml(
    xml_text: str,
    *,
    device_id: UUID,
    channel: str | None = None,
    hash_secret: bytes,
    command_line_mode: CommandLineMode = CommandLineMode.NONE,
    synthetic: bool = False,
) -> Event | None:
    """Parse a single Windows Event XML string into a normalized wire `Event`.

    Returns `None` for intentionally dropped noisy events (4624 type 5, 4672 for SYSTEM) or
    unsupported event IDs. Raises `ValueError` for malformed XML, DTDs/entities, or missing
    required System fields.
    """
    raw_bytes = xml_text.encode("utf-8")
    if len(raw_bytes) > MAX_XML_BYTES:
        raise ValueError("event XML exceeds maximum size")
    try:
        root = DefusedET.fromstring(raw_bytes)
    except (DefusedXmlException, DefusedET.ParseError) as exc:
        raise ValueError(f"invalid or unsafe event XML: {exc}") from exc

    system_elem = next((c for c in root if _local_tag(c.tag) == "System"), None)
    if system_elem is None:
        raise ValueError("missing <System> section")

    event_id_text: str | None = None
    record_id: int | None = None
    system_time: str | None = None
    provider: str | None = None
    xml_channel: str | None = None

    for elem in system_elem:
        tag = _local_tag(elem.tag)
        if tag == "EventID":
            event_id_text = _clean(elem.text)
        elif tag == "EventRecordID":
            record_id = _parse_int(elem.text)
        elif tag == "TimeCreated":
            system_time = _clean(elem.attrib.get("SystemTime"))
        elif tag == "Provider":
            provider = _clean(elem.attrib.get("Name"))
        elif tag == "Channel":
            xml_channel = _clean(elem.text)

    if event_id_text is None or record_id is None or system_time is None:
        raise ValueError("missing EventID, EventRecordID, or TimeCreated/@SystemTime")

    resolved_channel = channel or xml_channel or "Unknown"
    code = event_id_text
    occurred_at = _parse_windows_timestamp(system_time)
    event_uuid = compute_log_event_id(device_id, resolved_channel, record_id, system_time, code)
    source = Source(
        collector="eventlog",
        channel=resolved_channel,
        provider=provider,
        code=code,
        record_id=record_id,
    )

    ed = _extract_event_data(root)
    ud = _extract_user_data(root)

    if code == "4624":
        logon_type = _parse_int(ed.get("LogonType"))
        if logon_type == 5:
            return None  # Drop noisy service logons
        target_user = _build_user(
            name=_clean(ed.get("TargetUserName")),
            domain=_clean(ed.get("TargetDomainName")),
            sid=_clean(ed.get("TargetUserSid")),
            logon_id=_clean(ed.get("TargetLogonId")),
        )
        if target_user is None:
            raise ValueError("4624 event missing target user fields")
        return Event(
            event_id=event_uuid,
            occurred_at=occurred_at,
            category=Category.AUTHENTICATION,
            action="logon",
            outcome="success",
            synthetic=synthetic,
            source=source,
            target_user=target_user,
            auth=Auth(logon_type=logon_type),
            src=_build_endpoint(ed.get("IpAddress"), ed.get("IpPort")),
        )

    if code == "4625":
        logon_type = _parse_int(ed.get("LogonType"))
        status_raw = _clean(ed.get("Status"))
        sub_status_raw = _clean(ed.get("SubStatus"))
        status = status_raw.lower() if status_raw else None
        sub_status = sub_status_raw.lower() if sub_status_raw else None
        target_name = _clean(ed.get("TargetUserName"))
        if target_name and sub_status == UNKNOWN_USER_SUB_STATUS:
            # R17: users occasionally type passwords into the username field
            target_name = hash_unknown_username(target_name, hash_secret)
        target_user = _build_user(
            name=target_name,
            domain=_clean(ed.get("TargetDomainName")),
            sid=_clean(ed.get("TargetUserSid")),
            logon_id=_clean(ed.get("TargetLogonId")),
        )
        if target_user is None:
            raise ValueError("4625 event missing target user fields")
        return Event(
            event_id=event_uuid,
            occurred_at=occurred_at,
            category=Category.AUTHENTICATION,
            action="logon",
            outcome="failure",
            synthetic=synthetic,
            source=source,
            target_user=target_user,
            auth=Auth(logon_type=logon_type, status=status, sub_status=sub_status),
            src=_build_endpoint(ed.get("IpAddress"), ed.get("IpPort")),
        )

    if code == "4672":
        subj_sid = _clean(ed.get("SubjectUserSid"))
        subj_name = _clean(ed.get("SubjectUserName"))
        if _is_system_account(subj_sid, subj_name):
            return None  # Drop 4672 for SYSTEM
        target_user = _build_user(
            name=subj_name,
            domain=_clean(ed.get("SubjectDomainName")),
            sid=subj_sid,
            logon_id=_clean(ed.get("SubjectLogonId")),
        )
        if target_user is None:
            raise ValueError("4672 event missing subject user fields")
        return Event(
            event_id=event_uuid,
            occurred_at=occurred_at,
            category=Category.AUTHENTICATION,
            action="privileged_logon",
            outcome="success",
            synthetic=synthetic,
            source=source,
            target_user=target_user,
        )

    if code == "4688":
        raw_cmdline = _clean(ed.get("CommandLine"))
        encoded_cmd = detect_encoded_command(raw_cmdline)
        stored_cmdline: str | None = None
        if command_line_mode == CommandLineMode.REDACTED and raw_cmdline is not None:
            # Never keep base64 encoded command arguments even in redacted mode (R16).
            stored_cmdline = None if encoded_cmd else redact_command_line(raw_cmdline)

        new_path = _clean(ed.get("NewProcessName"))
        parent_path = _clean(ed.get("ParentProcessName"))
        # In Windows 4688 XML, `ProcessId` is the PARENT PID and `NewProcessId` is the child PID.
        parent_pid = _parse_int(ed.get("ProcessId"))
        child_pid = _parse_int(ed.get("NewProcessId"))
        parent = Parent(pid=parent_pid, name=_basename(parent_path), path=parent_path)
        if parent.pid is None and parent.name is None and parent.path is None:
            parent_obj: Parent | None = None
        else:
            parent_obj = parent

        actor = _build_user(
            name=_clean(ed.get("SubjectUserName")),
            domain=_clean(ed.get("SubjectDomainName")),
            sid=_clean(ed.get("SubjectUserSid")),
            logon_id=_clean(ed.get("SubjectLogonId")),
        )
        return Event(
            event_id=event_uuid,
            occurred_at=occurred_at,
            category=Category.PROCESS,
            action="process_started",
            outcome="success",
            synthetic=synthetic,
            source=source,
            actor=actor,
            process=Process(
                pid=child_pid,
                name=_basename(new_path),
                path=new_path,
                command_line=stored_cmdline,
                encoded_command=encoded_cmd,
                parent=parent_obj,
            ),
        )

    if code in ("4697", "7045"):
        raw_path = ed.get("ImagePath") if code == "7045" else ed.get("ServiceFileName")
        raw_account = ed.get("AccountName") if code == "7045" else ed.get("ServiceAccount")
        actor = None
        if code == "4697":
            actor = _build_user(
                name=_clean(ed.get("SubjectUserName")),
                domain=_clean(ed.get("SubjectDomainName")),
                sid=_clean(ed.get("SubjectUserSid")),
                logon_id=_clean(ed.get("SubjectLogonId")),
            )
        return Event(
            event_id=event_uuid,
            occurred_at=occurred_at,
            category=Category.SERVICE,
            action="service_installed",
            outcome="success",
            synthetic=synthetic,
            source=source,
            actor=actor,
            service=Service(
                name=_clean(ed.get("ServiceName")),
                path=redact_service_path(_clean(raw_path)),
                start_type=_clean(ed.get("ServiceStartType") or ed.get("StartType")),
                account=_clean(raw_account),
            ),
        )

    if code == "4698":
        actor = _build_user(
            name=_clean(ed.get("SubjectUserName")),
            domain=_clean(ed.get("SubjectDomainName")),
            sid=_clean(ed.get("SubjectUserSid")),
            logon_id=_clean(ed.get("SubjectLogonId")),
        )
        task_command = _extract_task_command(ed.get("TaskContent"))
        return Event(
            event_id=event_uuid,
            occurred_at=occurred_at,
            category=Category.SCHEDULED_TASK,
            action="task_created",
            outcome="success",
            synthetic=synthetic,
            source=source,
            actor=actor,
            task=Task(
                name=_clean(ed.get("TaskName")),
                command=task_command,
            ),
        )

    if code == "4719":
        actor = _build_user(
            name=_clean(ed.get("SubjectUserName")),
            domain=_clean(ed.get("SubjectDomainName")),
            sid=_clean(ed.get("SubjectUserSid")),
            logon_id=_clean(ed.get("SubjectLogonId")),
        )
        return Event(
            event_id=event_uuid,
            occurred_at=occurred_at,
            category=Category.AUDIT_LOG,
            action="audit_policy_changed",
            outcome="success",
            synthetic=synthetic,
            source=source,
            actor=actor,
            control=Control(
                product="Windows audit policy",
                setting=_clean(ed.get("SubcategoryGuid")) or _clean(ed.get("CategoryId")),
                new_value=_clean(ed.get("AuditPolicyChanges")),
            ),
        )

    if code == "4720":
        actor = _build_user(
            name=_clean(ed.get("SubjectUserName")),
            domain=_clean(ed.get("SubjectDomainName")),
            sid=_clean(ed.get("SubjectUserSid")),
            logon_id=_clean(ed.get("SubjectLogonId")),
        )
        target_user = _build_user(
            name=_clean(ed.get("TargetUserName")),
            domain=_clean(ed.get("TargetDomainName")),
            sid=_clean(ed.get("TargetSid") or ed.get("TargetUserSid")),
        )
        return Event(
            event_id=event_uuid,
            occurred_at=occurred_at,
            category=Category.ACCOUNT,
            action="user_created",
            outcome="success",
            synthetic=synthetic,
            source=source,
            actor=actor,
            target_user=target_user,
        )

    if code == "4732":
        actor = _build_user(
            name=_clean(ed.get("SubjectUserName")),
            domain=_clean(ed.get("SubjectDomainName")),
            sid=_clean(ed.get("SubjectUserSid")),
            logon_id=_clean(ed.get("SubjectLogonId")),
        )
        target_user = _build_user(
            name=_clean(ed.get("MemberName")),
            sid=_clean(ed.get("MemberSid")),
        )
        group_name = _clean(ed.get("TargetUserName"))
        group_sid = _clean(ed.get("TargetSid"))
        group = Group(name=group_name, sid=group_sid) if (group_name or group_sid) else None
        return Event(
            event_id=event_uuid,
            occurred_at=occurred_at,
            category=Category.ACCOUNT,
            action="group_member_added",
            outcome="success",
            synthetic=synthetic,
            source=source,
            actor=actor,
            target_user=target_user,
            group=group,
        )

    if code in ("1102", "104"):
        # 1102 and 104 place cleared-by fields inside <UserData><LogFileCleared>, not <EventData>.
        actor = _build_user(
            name=_clean(ud.get("SubjectUserName")),
            domain=_clean(ud.get("SubjectDomainName")),
            sid=_clean(ud.get("SubjectUserSid")),
            logon_id=_clean(ud.get("SubjectLogonId")),
        )
        return Event(
            event_id=event_uuid,
            occurred_at=occurred_at,
            category=Category.AUDIT_LOG,
            action="log_cleared",
            outcome="success",
            synthetic=synthetic,
            source=source,
            actor=actor,
        )

    if code in _DEFENDER_SETTING_BY_CODE:
        action, setting, new_value = _DEFENDER_SETTING_BY_CODE[code]
        return Event(
            event_id=event_uuid,
            occurred_at=occurred_at,
            category=Category.SECURITY_CONTROL,
            action=action,
            outcome="success",
            synthetic=synthetic,
            source=source,
            control=Control(
                product="Microsoft Defender Antivirus",
                setting=setting,
                new_value=new_value,
            ),
        )

    if code == "5007":
        return Event(
            event_id=event_uuid,
            occurred_at=occurred_at,
            category=Category.SECURITY_CONTROL,
            action="config_changed",
            outcome="success",
            synthetic=synthetic,
            source=source,
            control=Control(
                product="Microsoft Defender Antivirus",
                setting=_clean(ed.get("New Value")) or _clean(ed.get("Old Value")),
                old_value=_clean(ed.get("Old Value")),
                new_value=_clean(ed.get("New Value")),
            ),
        )

    if code == "1116":
        return Event(
            event_id=event_uuid,
            occurred_at=occurred_at,
            category=Category.SECURITY_CONTROL,
            action="malware_detected",
            outcome="unknown",
            synthetic=synthetic,
            source=source,
            control=Control(
                product="Microsoft Defender Antivirus",
                threat_name=_clean(ed.get("Threat Name")),
            ),
        )

    return None
