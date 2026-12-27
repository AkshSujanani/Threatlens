"""Deterministic generator for the five ThreatLens v0.1 demo & evaluation scenarios.

Guarantees:
- Uses a single `random.Random(seed)` and a fixed UTC base timestamp (no `now()` or `uuid4()`).
- Sets `synthetic=True` on every emitted event and uses RFC 5737 documentation IP ranges.
- Writes ground-truth labels exclusively to a separate `*.labels.jsonl` file.
- `persistence` shares one `logon_id` across `4720`, `4732`, and `4698`, plus `7045`.
"""

import json
import random
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid5

from threatlens_agent.models import (
    Auth,
    Category,
    Endpoint,
    Event,
    Group,
    Network,
    Parent,
    Process,
    Service,
    Source,
    Task,
    User,
)
from threatlens_agent.normalize import EVENT_ID_NAMESPACE, compute_log_event_id
from threatlens_agent.redact import hash_unknown_username

SIM_DEVICE_ID = UUID("0198f3a0-0000-7000-8000-000000000101")
SIM_HOSTNAME = "SIM-WIN-01"
BASE_TIME = datetime(2026, 12, 26, 9, 0, 0, tzinfo=UTC)
SIM_HASH_KEY = b"threatlens-sim-deterministic-key-0123456789"

SCENARIOS = (
    "baseline",
    "brute_force_success",
    "persistence",
    "log_clearing",
    "noisy_benign",
)


@dataclass(frozen=True)
class LabelRow:
    line: int
    scenario: str
    malicious: bool
    expected_rule: str | None


def _fmt_system_time(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f0Z")


def _sim_poll_id(scenario: str, seq: int) -> UUID:
    return uuid5(EVENT_ID_NAMESPACE, f"sim|{SIM_DEVICE_ID}|{scenario}|{seq}")


def _user(
    name: str,
    *,
    domain: str = SIM_HOSTNAME,
    sid: str | None = None,
    logon_id: str | None = None,
) -> User:
    return User(name=name, domain=domain, sid=sid, logon_id=logon_id)


def _log_source(channel: str, provider: str, code: str, record_id: int) -> Source:
    return Source(
        collector="eventlog",
        channel=channel,
        provider=provider,
        code=code,
        record_id=record_id,
    )


def _sec_event_id(record_id: int, dt: datetime, code: str) -> UUID:
    return compute_log_event_id(SIM_DEVICE_ID, "Security", record_id, _fmt_system_time(dt), code)


def _sys_event_id(record_id: int, dt: datetime, code: str) -> UUID:
    return compute_log_event_id(SIM_DEVICE_ID, "System", record_id, _fmt_system_time(dt), code)


def generate_scenario(scenario: str, seed: int = 42) -> tuple[list[Event], list[LabelRow]]:
    """Return `(events, labels)` deterministically for a given scenario and seed."""
    if scenario not in SCENARIOS:
        raise ValueError(f"Unknown scenario {scenario!r}; expected one of {SCENARIOS}")

    rng = random.Random(seed)  # noqa: S311 - deterministic demo/test generator
    events: list[Event] = []
    labels: list[LabelRow] = []
    record_id = 50_000 + rng.randint(0, 1000)

    def add(ev: Event, *, malicious: bool, expected_rule: str | None = None) -> None:
        events.append(ev)
        labels.append(
            LabelRow(
                line=len(events),
                scenario=scenario,
                malicious=malicious,
                expected_rule=expected_rule,
            )
        )

    alice_sid = "S-1-5-21-1004336348-1177238915-682003330-1001"
    bob_sid = "S-1-5-21-1004336348-1177238915-682003330-1002"
    carol_sid = "S-1-5-21-1004336348-1177238915-682003330-1003"
    users = [("alice", alice_sid), ("bob", bob_sid), ("carol", carol_sid)]

    if scenario == "baseline":
        ts = BASE_TIME
        for idx in range(24):
            uname, usid = users[idx % len(users)]
            logon_id = f"0x{0x30000 + idx:x}"
            record_id += 1
            add(
                Event(
                    event_id=_sec_event_id(record_id, ts, "4624"),
                    occurred_at=ts,
                    category=Category.AUTHENTICATION,
                    action="logon",
                    outcome="success",
                    synthetic=True,
                    source=_log_source(
                        "Security", "Microsoft-Windows-Security-Auditing", "4624", record_id
                    ),
                    target_user=_user(uname, sid=usid, logon_id=logon_id),
                    auth=Auth(logon_type=2),
                ),
                malicious=False,
            )
            proc_ts = ts + timedelta(seconds=rng.randint(10, 90))
            record_id += 1
            proc_name = rng.choice(["notepad.exe", "explorer.exe", "code.exe"])
            add(
                Event(
                    event_id=_sec_event_id(record_id, proc_ts, "4688"),
                    occurred_at=proc_ts,
                    category=Category.PROCESS,
                    action="process_started",
                    outcome="success",
                    synthetic=True,
                    source=_log_source(
                        "Security", "Microsoft-Windows-Security-Auditing", "4688", record_id
                    ),
                    actor=_user(uname, sid=usid, logon_id=logon_id),
                    process=Process(
                        pid=4000 + idx * 10,
                        name=proc_name,
                        path=f"C:\\Program Files\\Apps\\{proc_name}",
                        encoded_command=None,
                        parent=Parent(
                            pid=1200, name="explorer.exe", path="C:\\Windows\\explorer.exe"
                        ),
                    ),
                ),
                malicious=False,
            )
            net_ts = proc_ts + timedelta(seconds=30)
            add(
                Event(
                    event_id=_sim_poll_id(scenario, idx + 1),
                    occurred_at=net_ts,
                    category=Category.NETWORK,
                    action="connection_observed",
                    outcome="unknown",
                    synthetic=True,
                    source=Source(collector="poll"),
                    process=Process(
                        pid=4000 + idx * 10,
                        name=proc_name,
                        path=f"C:\\Program Files\\Apps\\{proc_name}",
                    ),
                    src=Endpoint(ip="192.0.2.10", port=50000 + idx),
                    dst=Endpoint(ip="192.0.2.200", port=443),
                    network=Network(protocol="tcp", direction="outbound", state="established"),
                ),
                malicious=False,
            )
            ts += timedelta(minutes=rng.randint(12, 20))

        # Two isolated benign typos (well below brute-force threshold).
        for offset in (1, 2):
            fail_ts = BASE_TIME + timedelta(hours=offset, minutes=5)
            record_id += 1
            add(
                Event(
                    event_id=_sec_event_id(record_id, fail_ts, "4625"),
                    occurred_at=fail_ts,
                    category=Category.AUTHENTICATION,
                    action="logon",
                    outcome="failure",
                    synthetic=True,
                    source=_log_source(
                        "Security", "Microsoft-Windows-Security-Auditing", "4625", record_id
                    ),
                    target_user=_user("bob"),
                    auth=Auth(logon_type=2, status="0xc000006d", sub_status="0xc000006a"),
                ),
                malicious=False,
            )

    elif scenario == "brute_force_success":
        src_ip = "198.51.100.42"
        ts = BASE_TIME
        # 15 rapid failed logons (12 bad password for alice + 3 unknown username hashed per R17)
        for idx in range(15):
            record_id += 1
            is_unknown = idx in (3, 7, 11)
            target_name = (
                hash_unknown_username(f"wrong_user_{idx}", SIM_HASH_KEY) if is_unknown else "alice"
            )
            sub_status = "0xc0000064" if is_unknown else "0xc000006a"
            add(
                Event(
                    event_id=_sec_event_id(record_id, ts, "4625"),
                    occurred_at=ts,
                    category=Category.AUTHENTICATION,
                    action="logon",
                    outcome="failure",
                    synthetic=True,
                    source=_log_source(
                        "Security", "Microsoft-Windows-Security-Auditing", "4625", record_id
                    ),
                    target_user=_user(target_name),
                    auth=Auth(logon_type=3, status="0xc000006d", sub_status=sub_status),
                    src=Endpoint(ip=src_ip, port=51000 + idx),
                ),
                malicious=True,
                expected_rule="TL-AUTH-001",
            )
            ts += timedelta(seconds=rng.randint(8, 18))

        # Successful network logon within 15 minutes of the failures.
        success_ts = ts + timedelta(seconds=25)
        record_id += 1
        add(
            Event(
                event_id=_sec_event_id(record_id, success_ts, "4624"),
                occurred_at=success_ts,
                category=Category.AUTHENTICATION,
                action="logon",
                outcome="success",
                synthetic=True,
                source=_log_source(
                    "Security", "Microsoft-Windows-Security-Auditing", "4624", record_id
                ),
                target_user=_user("alice", sid=alice_sid, logon_id="0x4b2c0"),
                auth=Auth(logon_type=3),
                src=Endpoint(ip=src_ip, port=51100),
            ),
            malicious=True,
            expected_rule="TL-AUTH-003",
        )

    elif scenario == "persistence":
        # Acceptance criterion 2: 4720, 4732, and 4698 share ONE logon_id, plus 7045.
        shared_logon_id = "0x5a9e1"
        actor = _user("alice", sid=alice_sid, logon_id=shared_logon_id)
        created_sid = "S-1-5-21-1004336348-1177238915-682003330-1105"

        t0 = BASE_TIME + timedelta(minutes=2)
        record_id += 1
        add(
            Event(
                event_id=_sec_event_id(record_id, t0, "4720"),
                occurred_at=t0,
                category=Category.ACCOUNT,
                action="user_created",
                outcome="success",
                synthetic=True,
                source=_log_source(
                    "Security", "Microsoft-Windows-Security-Auditing", "4720", record_id
                ),
                actor=actor,
                target_user=_user("svc_backup", sid=created_sid),
            ),
            malicious=True,
            expected_rule="TL-ACCT-001",
        )

        t1 = t0 + timedelta(seconds=21)
        record_id += 1
        add(
            Event(
                event_id=_sec_event_id(record_id, t1, "4732"),
                occurred_at=t1,
                category=Category.ACCOUNT,
                action="group_member_added",
                outcome="success",
                synthetic=True,
                source=_log_source(
                    "Security", "Microsoft-Windows-Security-Auditing", "4732", record_id
                ),
                actor=actor,
                target_user=User(sid=created_sid),
                group=Group(name="Administrators", sid="S-1-5-32-544"),
            ),
            malicious=True,
            expected_rule="TL-ACCT-002",
        )

        t2 = t1 + timedelta(seconds=42)
        record_id += 1
        add(
            Event(
                event_id=_sec_event_id(record_id, t2, "4698"),
                occurred_at=t2,
                category=Category.SCHEDULED_TASK,
                action="task_created",
                outcome="success",
                synthetic=True,
                source=_log_source(
                    "Security", "Microsoft-Windows-Security-Auditing", "4698", record_id
                ),
                actor=actor,
                task=Task(name="\\TLUpdater", command="C:\\Users\\Public\\tlupdater.exe"),
            ),
            malicious=True,
            expected_rule="TL-TASK-001",
        )

        t3 = t2 + timedelta(seconds=35)
        record_id += 1
        add(
            Event(
                event_id=_sys_event_id(record_id, t3, "7045"),
                occurred_at=t3,
                category=Category.SERVICE,
                action="service_installed",
                outcome="success",
                synthetic=True,
                source=_log_source("System", "Service Control Manager", "7045", record_id),
                service=Service(
                    name="TLUpdaterSvc",
                    path="C:\\Users\\Public\\tlupdater.exe",
                    start_type="auto start",
                    account="LocalSystem",
                ),
            ),
            malicious=True,
            expected_rule="TL-SVC-001",
        )

    elif scenario == "log_clearing":
        t0 = BASE_TIME + timedelta(minutes=10)
        record_id += 1
        add(
            Event(
                event_id=_sec_event_id(record_id, t0, "1102"),
                occurred_at=t0,
                category=Category.AUDIT_LOG,
                action="log_cleared",
                outcome="success",
                synthetic=True,
                source=_log_source("Security", "Microsoft-Windows-Eventlog", "1102", record_id),
                actor=_user("alice", sid=alice_sid, logon_id="0x6c210"),
            ),
            malicious=True,
            expected_rule="TL-LOG-001",
        )

        t1 = t0 + timedelta(seconds=4)
        record_id += 1
        add(
            Event(
                event_id=_sys_event_id(record_id, t1, "104"),
                occurred_at=t1,
                category=Category.AUDIT_LOG,
                action="log_cleared",
                outcome="success",
                synthetic=True,
                source=_log_source("System", "Microsoft-Windows-Eventlog", "104", record_id),
                actor=_user("alice"),
            ),
            malicious=True,
            expected_rule="TL-LOG-001",
        )

        t2 = t1 + timedelta(seconds=6)
        add(
            Event(
                event_id=_sim_poll_id(scenario, 1),
                occurred_at=t2,
                category=Category.AGENT,
                action="collection_gap",
                outcome="unknown",
                synthetic=True,
                source=Source(collector="agent", channel="Security"),
            ),
            malicious=True,
        )

    elif scenario == "noisy_benign":
        ts = BASE_TIME
        actor = _user("SYSTEM", domain="NT AUTHORITY", sid="S-1-5-18", logon_id="0x3e7")
        for idx in range(5):
            record_id += 1
            add(
                Event(
                    event_id=_sys_event_id(record_id, ts, "7045"),
                    occurred_at=ts,
                    category=Category.SERVICE,
                    action="service_installed",
                    outcome="success",
                    synthetic=True,
                    source=_log_source("System", "Service Control Manager", "7045", record_id),
                    service=Service(
                        name=f"ContosoUpdater{idx + 1}",
                        path=f"C:\\Program Files\\Contoso\\Updater\\svc{idx + 1}.exe",
                        start_type="demand start",
                        account="LocalSystem",
                    ),
                ),
                malicious=False,
            )
            task_ts = ts + timedelta(seconds=20)
            record_id += 1
            add(
                Event(
                    event_id=_sec_event_id(record_id, task_ts, "4698"),
                    occurred_at=task_ts,
                    category=Category.SCHEDULED_TASK,
                    action="task_created",
                    outcome="success",
                    synthetic=True,
                    source=_log_source(
                        "Security", "Microsoft-Windows-Security-Auditing", "4698", record_id
                    ),
                    actor=actor,
                    task=Task(
                        name=f"\\Contoso\\UpdateCheck{idx + 1}",
                        command="C:\\Program Files\\Contoso\\Updater\\check.exe",
                    ),
                ),
                malicious=False,
            )
            ts += timedelta(minutes=rng.randint(3, 8))

    return events, labels


def write_scenario_files(
    scenario: str,
    *,
    seed: int,
    out_dir: Path,
) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    events, labels = generate_scenario(scenario, seed=seed)
    events_path = out_dir / f"{scenario}.jsonl"
    labels_path = out_dir / f"{scenario}.labels.jsonl"

    event_lines = [
        json.dumps(ev.to_wire_dict(), separators=(",", ":"), sort_keys=False) for ev in events
    ]
    label_lines = [
        json.dumps(
            {
                "line": lbl.line,
                "scenario": lbl.scenario,
                "malicious": lbl.malicious,
                "expected_rule": lbl.expected_rule,
            },
            separators=(",", ":"),
        )
        for lbl in labels
    ]

    events_path.write_text("\n".join(event_lines) + "\n", encoding="utf-8")
    labels_path.write_text("\n".join(label_lines) + "\n", encoding="utf-8")
    return events_path, labels_path
