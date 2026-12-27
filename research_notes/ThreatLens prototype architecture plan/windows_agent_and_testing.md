# Windows endpoint agent, local simulation, security verification and phasing (ThreatLens v0.1)

Date: 2026-12-26. Evidence labels used below:
- **[Tested]** = run by me on Linux, Python 3.14.8, in a scratch venv. Commands and results are described inline.
- **[Read]** = read in the linked source.
- **[Inference]** = my engineering judgement.
- **Nothing Windows-specific was executed.** No Windows machine was available. All pywin32, auditpol, DPAPI, schtasks and PyInstaller behaviour is read, type-checked or simulated with fakes only, and must be confirmed on a Windows VM or CI runner.

**Decisions in one place**

| Topic | v0.1 decision |
|---|---|
| Python | 3.14 for agent and CI |
| Event log | pywin32 `EvtSubscribe` pull mode, bookmark stored in SQLite. Fallback: `wevtutil qe /bm /sbm /f:xml` |
| Channels | Security, System, Microsoft-Windows-Windows Defender/Operational. No Sysmon |
| psutil | Low-rate connection snapshot and inventory only; never the source of truth for process creation |
| Transport | HTTPS, JSON batch, gzip, `httpx2`, SQLite outbox, delete only after server acknowledgement |
| Auth | One-time enrolment token exchanged for an opaque per-device bearer credential, SHA-256 hashed server-side |
| Secret at rest | DPAPI blob plus restrictive file ACL |
| Run mode | Elevated console for the demo; startup scheduled task as a stretch; Windows service in v0.2 |
| Packaging | PyInstaller **onedir**, built on GitHub `windows-latest`, unsigned |
| Demo | Seeded generator + JSONL replay through the same outbox and transport code |
| Command lines | Off by default; opt-in and redacted |

## 1. Reading Windows Event Logs from Python

### Takeaway
Use pywin32's modern `win32evtlog.Evt*` API as a pull subscription with a persisted bookmark. Keep `wevtutil` as the fallback. All parsing goes into a pure XML-to-event function that runs on Linux, so only about 40 lines are untestable there.

### Cited Findings

**API behaviour**
- `EvtSubscribe` supports a poll model (signal object plus `EvtNext`) and a push model (callback). Analytic and Debug channels cannot be subscribed to. XPath with more than 20 expressions must be a structured XML query. — [EvtSubscribe](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtsubscribe)
- Bookmark procedure: create an empty bookmark, update it with the last event, render it with `EvtRenderBookmark`, persist the XML, then re-create it from that XML on restart. — [Bookmarking Events](https://learn.microsoft.com/en-us/windows/win32/wes/bookmarking-events)
- With `EvtSubscribeStrict`, a subscription fails with `ERROR_NOT_FOUND` if the bookmarked event is gone. Without it, reading silently resumes after the closest event. Strict mode is therefore how the agent detects a cleared or rolled-over log. — [EVT_SUBSCRIBE_FLAGS](https://learn.microsoft.com/en-us/windows/win32/api/winevt/ne-winevt-evt_subscribe_flags)
- pywin32 exposes `EvtSubscribe`, `EvtNext`, `EvtRender`, `EvtCreateBookmark` and `EvtUpdateBookmark` with keyword arguments. It releases the GIL in these calls, and `EvtNext` returns an empty tuple when there are no more items; other errors (including timeout) raise. — [pywin32 win32evtlog.i](https://raw.githubusercontent.com/mhammond/pywin32/main/win32/src/win32evtlog.i)
- `wevtutil qe` supports `/q` XPath, `/f:xml`, `/c` count, `/bm` (read a bookmark file) and `/sbm` (save a bookmark file), so the fallback also survives restarts. — [wevtutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil)

**Versions and wheels**
- pywin32 build 312 (2026-06-04) has cp314 and cp315 wheels for win32, win_amd64 and win_arm64. — [PyPI pywin32](https://pypi.org/pypi/pywin32/json)
- [Tested] `pip download --platform win_amd64 --python-version 3.14 --only-binary=:all:` succeeded for pywin32 312, psutil 7.2.2, keyring 25.7.0, truststore 0.10.5, PyInstaller 6.22.3, cx_Freeze 8.8.0, evtx 0.19.0 and pydantic 2.14.4 (top-level wheels, `--no-deps`). The pywin32 wheel contains `win32evtlog.pyd`, `win32crypt.pyd`, `servicemanager.pyd` and `pythonservice.exe`.

**Privileges**
- Microsoft's example ACL for event logs grants read to S-1-5-32-573, the Event Log Readers group. — [Set event log security](https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/set-event-log-security-locally-or-via-group-policy)
- Reports conflict on whether group membership alone is always enough for the Security log; one user was in the group and still could not read it. — [Microsoft Q&A](https://learn.microsoft.com/en-us/answers/questions/2197624/granting-non-admin-user-read-only-access-to-window). Check `wevtutil gl Security` on the target.

**Event shape**
- 1102 carries its fields in `<UserData><LogFileCleared>`, not `<EventData>`, and its provider is `Microsoft-Windows-Eventlog`. A parser that only reads `EventData` loses who cleared the log. — [Event 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)

### Comparison [Inference from the sources above]

| Option | Bookmarks | Cost | Linux testability | Verdict |
|---|---|---|---|---|
| pywin32 `EvtSubscribe` pull | Native XML bookmark, gap detection via Strict | In-process, event-driven | Thin wrapper is faked; types checked with `types-pywin32` | **Primary** |
| `wevtutil qe` | `/bm` + `/sbm` files | New process per poll per channel | Subprocess output is easy to fake | **Fallback** (no native dependency) |
| `Get-WinEvent` | Must be hand-built | PowerShell start-up on every poll; adds its own process events to the log | Easy to fake | Manual diagnosis only |
| pywin32 legacy `ReadEventLog` | Record offsets only | In-process | Same | Do not use; old API |

### Code sketch
[Tested] `mypy --platform win32 --python-version 3.14` with `types-pywin32` 312.0.0.20261224 reports no issues. Against hand-written fakes on Linux it read 200 events, resumed after a restart with no duplicates (250 of 250 unique), and reported a gap when the bookmarked record had vanished. **It has not been run on Windows.**

```python
from collections.abc import Callable
import pywintypes, win32event
import win32evtlog as w

ERROR_NOT_FOUND, ERROR_TIMEOUT = 1168, 1460

def _next(sub, n: int = 64):
    try:
        return w.EvtNext(sub, n, 1000)
    except pywintypes.error as e:
        if e.winerror == ERROR_TIMEOUT:
            return ()
        raise

def collect(channel: str, xpath: str, saved: str | None, stop,
            persist: Callable[[list[str], str], None],      # ONE SQLite transaction
            on_gap: Callable[[str], None]) -> None:
    signal = win32event.CreateEvent(None, True, True, None)  # manual-reset, starts signalled
    bm = w.EvtCreateBookmark(saved)
    if saved is None:
        sub = w.EvtSubscribe(channel, w.EvtSubscribeToFutureEvents, SignalEvent=signal, Query=xpath)
    else:
        flags = w.EvtSubscribeStartAfterBookmark
        try:
            sub = w.EvtSubscribe(channel, flags | w.EvtSubscribeStrict,
                                 SignalEvent=signal, Query=xpath, Bookmark=bm)
        except pywintypes.error as e:
            if e.winerror != ERROR_NOT_FOUND:
                raise                                        # 5 = no right to read this channel
            on_gap(channel)                                  # log cleared or rolled over
            sub = w.EvtSubscribe(channel, flags, SignalEvent=signal, Query=xpath, Bookmark=bm)
    while win32event.WaitForMultipleObjects([stop, signal], False, 30_000) != win32event.WAIT_OBJECT_0:
        win32event.ResetEvent(signal)                        # reset BEFORE draining
        while events := _next(sub):
            xmls = [w.EvtRender(e, w.EvtRenderEventXml) for e in events]
            w.EvtUpdateBookmark(bm, events[-1])
            persist(xmls, w.EvtRender(bm, w.EvtRenderBookmark))
```

Example Security query: `*[System[(EventID=4624 or EventID=4625 or EventID=4688 or EventID=4697 or EventID=4698 or EventID=4720 or EventID=4732 or EventID=1102)]]`. System: 7045 and 104. Run one thread per channel, all writing through one queue-writer thread.

### Inferences
- `persist` must write the events and the bookmark in the **same** SQLite transaction. Otherwise a crash either loses or repeats events.
- First run should start at future events. Reading the whole historical log would flood the baseline and collect data from before consent was given.
- Render XML only. Never store localised message text.
- If Security is unreadable, keep running and report `security_log: access_denied` in the heartbeat.
- A gap should be sent as its own `agent.collection_gap` event. It is security-relevant.

### Gaps
- Live `EvtNext` timeout behaviour on a pull subscription through pywin32 is unverified; the sketch handles both outcomes.
- I found no reliable benchmark comparing pywin32, wevtutil and Get-WinEvent. Performance rankings above are reasoning only.

## 2. Audit policies, event IDs and Sysmon

### Takeaway
On a default Windows client, 4624, 4625 and 4720 are audited, but **4688, 4697, 4698 and 4732 are not**. The team must run a short, reversible setup script. 7045 gives service installs without that step. Leave Sysmon out of v0.1, although it is now a built-in optional feature of Windows 11.

### Cited Findings

Client defaults come from [Microsoft audit policy recommendations](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations) (a blank cell means no default is listed). GUIDs come from [MS-GPAC](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpac/77878370-0712-47cd-997d-b07053429f6d).

| Event | Subcategory (GUID prefix; the rest is `-69AE-11D9-BED3-505054503030`) | Client default | Action |
|---|---|---|---|
| 4624 / 4625 | Logon (`0CCE9215`) | Success and Failure (both on since Windows 10 1809) | None |
| 4720 | User Account Management (`0CCE9235`) | Success | None |
| 4732 | Security Group Management (`0CCE9237`) | Blank | Enable success |
| 4688 | Process Creation (`0CCE922B`) | Blank | Enable success |
| 4697 | Security System Extension (`0CCE9211`) | Blank | Enable success (optional; 7045 overlaps) |
| 4698 | Other Object Access Events (`0CCE9227`) | Blank | Enable success |
| 4946-4948 firewall rules | MPSSVC Rule-Level Policy Change (`0CCE9232`) | Blank | Optional |
| 1102 | "Other Events" ([doc](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)) | Generated whenever the Security log is cleared | None |
| 7045 | System log, not Security | See below | None expected |

- Subcategory references: [4697](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697), [4698](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698), [4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625).
- 7045 is written to the **System** log when a service is created. — [Microsoft blog](https://learn.microsoft.com/en-nz/archive/blogs/nathangau/using-scom-to-detect-service-creation). I found no Microsoft page stating outright that it needs no audit policy.
- 4697 does not log later changes to the service path or account. — [Event 4697](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697)
- 4625 sub-status codes useful to rules: 0xC0000064 unknown user, 0xC000006A bad password, 0xC0000072 disabled account; status 0xC0000234 locked out. — [Event 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- `auditpol /set` accepts subcategory GUIDs and needs write access to audit policy or `SeSecurityPrivilege`. — [auditpol set](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-set). The GUID examples printed on that page contain an extra digit; use the MS-GPAC values.
- Command lines in 4688 need a second setting that is off by default. Microsoft warns that they are logged in plain text, can contain passwords, and are readable by anyone who can read the Security log. — [Command line process auditing](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing)
- That policy maps to `HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit`, value `ProcessCreationIncludeCmdLine_Enabled`. The listed editions are Pro, Enterprise, Education and IoT; Home is not listed. — [Policy CSP](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-auditsettings)

**Defender** (channel `Windows Defender/Operational`): 1116 malware detected, 1117 action taken, 1118 action failed, 1119 critical failure, 5001 real-time protection disabled, 5004 and 5007 configuration changed, 5010 and 5012 scanning disabled, 5013 tamper protection blocked a change. — [Defender event IDs](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus)

**Firewall:** IDs in the firewall's own channel appear to differ between Windows versions (2004/2005 became 2097/2099 on Windows 10, 2071 on Windows 11). This is community reporting only. — [Microsoft Q&A](https://learn.microsoft.com/en-us/answers/a/1499317)

**Sysmon**
- Built-in Sysmon is an optional feature on Windows 11 and Windows Server 2025. — [Sysmon overview](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/overview). The command reference dates it from February 2026. — [sysmon command](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sysmon)
- It is disabled by default. Enable with `Enable-WindowsOptionalFeature -Online -FeatureName Sysmon`, then `sysmon -i`. It cannot coexist with standalone Sysmon. — [Enable Sysmon](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon)

### Setup script (untested; run elevated on an owned test machine)

```powershell
auditpol /backup /file:C:\ProgramData\ThreatLens\auditpol-before.csv
auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable   # 4688
auditpol /set /subcategory:"{0CCE9227-69AE-11D9-BED3-505054503030}" /success:enable   # 4698
auditpol /set /subcategory:"{0CCE9237-69AE-11D9-BED3-505054503030}" /success:enable   # 4732
auditpol /set /subcategory:"{0CCE9211-69AE-11D9-BED3-505054503030}" /success:enable   # 4697
# undo: auditpol /restore /file:C:\ProgramData\ThreatLens\auditpol-before.csv
```

### Inferences
- Use GUIDs, not names, because subcategory names are localised.
- The agent should **report** missing audit policy in its heartbeat and never change it silently. Changing it is an explicit administrator step.
- Treat 7045 and 4697 as one "service installed" event type, and count only one of them in rules.
- Drop 4624 logon type 5 (service) in the agent, and report how many were dropped.
- Leave firewall-rule events out of v0.1 rules until IDs are confirmed on the actual demo machine.
- Sysmon would add parent command lines, hashes and process GUIDs, but also a second schema, a filter configuration to maintain and more sensitive data. Reserve it as a later channel; the collector interface already allows it.

### Gaps
- I found no source confirming how `auditpol` or the command-line registry value behave on Windows Home. Use a Pro or Enterprise evaluation VM.

## 3. psutil for processes, services and connections

### Takeaway
psutil 7.2.2 is ready for Python 3.14, but polling cannot reliably see short-lived processes. Use event 4688 for process creation and psutil only for low-rate connection snapshots and inventory.

### Cited Findings
- psutil 7.2.2 (2026-01-28) ships a `cp37-abi3-win_amd64` wheel (works on standard 3.14) and a cp314t one. — [PyPI psutil](https://pypi.org/pypi/psutil/json)
- On Windows, `AccessDenied` is expected for other users' processes unless running with higher privileges; the docs suggest running as SYSTEM or as a service. — [psutil docs](https://psutil.readthedocs.io/stable/)
- `process_iter()` is preferred over `pids()` because it is safe from races, and it caches `Process` objects between calls. `oneshot()` speeds up reading several attributes. A PID can be reused, so identify a process by PID plus creation time. — [psutil docs](https://psutil.readthedocs.io/stable/)
- `win_service_iter()` lists services, and `binpath()` includes command-line arguments. — [psutil docs](https://psutil.readthedocs.io/stable/)
- [Tested, **Linux only**] 353 processes: 79 ms for the first scan, 18 ms for repeats. 1,219 connections: 21 ms. Do not quote these as Windows figures.
- [Tested, **Linux only**] Of 49 processes living 0.2 s each, a 5 s poll saw **0**.

### Inferences
- v0.1: poll connections every 30 s, keep only new `(process name, remote IP, remote port, protocol)` tuples, and send them as `network.connection_observed`. Mark them `collection_method: "poll"` so the UI and report do not overclaim.
- Diff services every 5 minutes at most; 7045 already covers creation. This can be dropped if time is short.
- Catch `NoSuchProcess` and `AccessDenied` per process. Count denials; do not log each one.

### Gaps
- Windows polling cost was not measured.

## 4. Privacy, data minimisation and consent

### Takeaway
Collect an allowlist of named fields, never raw XML, and leave command lines off by default. Redaction by regex is only a second line of defence: my test missed real secrets and also redacted harmless text.

### Cited Findings
- Command-line logging can expose passwords and user data in plain text. — [Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing)
- 4698 `TaskContent` contains the entire task XML, including author, user ID and commands. — [Event 4698](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698)
- ASVS 5.0.0 V16.2.5 requires logging of sensitive data to follow its protection level; V14.2.1 forbids secrets in URLs. — [ASVS 5.0.0 CSV](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)
- [Tested] A six-pattern redactor on 14 command lines:

| Result | Examples |
|---|---|
| Correctly redacted | `--password=…`, `net user bob P@ss1 /add`, `Authorization: Bearer …`, `https://u:tok@host`, `Password=…;`, `/pass:…` |
| **Missed** | `schtasks … /rp Pw123`, `mysql -phunter2`, base64 after `powershell -enc` |
| **False positives** | `ssh -p 22` (port), `cmd /c copy a b /p foo` |

### Inferences
Three modes, set locally and shown in the heartbeat:
1. `none` (**default**): image path and parent image only.
2. `redacted`: opt-in. Redact on the endpoint **before** writing to SQLite, then truncate to 1,024 characters.
3. No "raw" mode in v0.1.

Other rules:
- Drop the arguments of `-enc`/`-EncodedCommand` and send only `encoded_command: true`.
- From 4698 keep the task name, command path, logon type and run level. Discard the XML.
- People sometimes type a password into the username box. When 4625 has sub-status 0xC0000064 (unknown user), send a keyed hash of the username instead of the text. Rules can still count distinct names.
- Never collect file contents, browser history, keystrokes, screenshots, clipboard or environment variables. State this in the notice.
- Consent: `enrol` prints the notice, requires typing `I AGREE`, and records the version and time. Suggested text: "This agent sends security events (logons, process names, service, task and account changes, Defender alerts, network connection metadata) from this computer to <server>. Install it only on a device you own or are authorised to monitor. It is visible, can be stopped, and can be uninstalled at any time."
- The agent must be visible: normal process name, a `status` command, documented uninstall, no hiding.

### Gaps
- I did not research legal duties (for example India's DPDP Act). The notice above is not legal advice.

## 5. Agent structure, offline queue and transport

### Takeaway
Pipeline: collector, pure normaliser, SQLite outbox, sender. At-least-once delivery plus a unique `(device_id, event_id)` on the server gives effectively-once storage. Use exactly one SQLite connection for writing, because the SQLite bundled with Python 3.14 on Windows has a known rare WAL corruption bug.

### Cited Findings

**SQLite**
- In WAL mode, `synchronous=FULL` syncs every commit, while `NORMAL` may lose recent commits after a power failure. — [sqlite.org WAL](https://www.sqlite.org/wal.html)
- The "WAL-reset bug" can corrupt a database. It affects 3.7.0 to 3.51.2 and is fixed in 3.51.3, with backports in 3.44.6 and 3.50.7. It needs two or more connections writing or checkpointing at the same instant. — [sqlite.org WAL](https://www.sqlite.org/wal.html)
- CPython's Windows build pins SQLite **3.50.4** for 3.14.11 (3.13.18 and 3.14.8 are the same), which is in the affected range; 3.15.3 pins 3.53.4. — [3.14.11 build file](https://raw.githubusercontent.com/python/cpython/v3.14.11/PCbuild/get_externals.bat), [3.15.3 build file](https://raw.githubusercontent.com/python/cpython/v3.15.3/PCbuild/get_externals.bat)
- [Tested] The Linux development Python has SQLite 3.53.4, so this difference would not show up locally.

**HTTP client**
- HTTPX2 is Pydantic's maintained continuation of HTTPX, started because of limited HTTPX activity. Version 2.18.2, 2026-12-23. — [PyPI httpx2](https://pypi.org/project/httpx2/)
- Starlette 1.11.2's `full` extra asks for `httpx2>=2.0.0` and `httpx<0.29.0`, so the newest httpx (0.29.0) conflicts with it. — [PyPI starlette](https://pypi.org/pypi/starlette/json). Use `httpx2` in both agent and backend tests.
- `Retry-After` is either an integer number of seconds or an HTTP date; handle both. — [RFC 9110 10.2.3](https://www.rfc-editor.org/rfc/rfc9110.html#name-retry-after)

**DPAPI and keyring**
- Default DPAPI scope: normally only the same user on the same computer can decrypt. With `CRYPTPROTECT_LOCAL_MACHINE`, **any** user on that computer can. — [CryptProtectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)
- keyring's Windows backend is Windows Credential Locker. — [keyring on PyPI](https://pypi.org/project/keyring/). [Inference] It adds a dependency without solving the enrol-as-admin, run-as-SYSTEM problem described below, so call DPAPI directly through pywin32.

**Prototype results [Tested, Linux]**

| Check | Result |
|---|---|
| Same 2,000 events queued twice | Queue depth 2,000 |
| Three injected faults (response lost twice, one 503 with `Retry-After: 1`) | 2,000 unique events at the server; 500 received more than once and deduplicated by ID; queue empty |
| Queue capped at 100, given 300 events | 100 kept, 200 counted as dropped, all 15 high-priority 4625 events kept |
| `SIGKILL` during writes, 10 runs | 10 of 10: rows matched the bookmark, integrity check ok |
| Gzip of 500 synthetic events | 139,492 to 18,800 bytes (7.4x) |

`SIGKILL` does not simulate power loss.

### Recommended layout

```
agents/windows/threatlens_agent/
  cli.py          enrol | run | status | replay | unenrol
  config.py       pydantic-settings, TOML file
  collectors/     base.py  eventlog_win.py  wevtutil.py  psutil_net.py  replay.py
  normalize.py    XML -> AgentEvent; no Windows imports
  redact.py       pure functions
  outbox.py       SQLite
  transport.py    httpx2, gzip, retry
  secrets.py      dpapi (Windows) | 0600 file (Linux simulator)
  heartbeat.py
```

```python
class Collector(Protocol):
    name: str
    def run(self, emit: Callable[[Sequence[RawRecord], str | None], None], stop: StopSignal) -> None: ...
    def health(self) -> CollectorHealth: ...   # ok | access_denied | audit_disabled | gap | error
```

### Wire contract

`POST /api/v1/agent/events`, `Authorization: Bearer <device credential>`, `Content-Encoding: gzip`

```json
{"schema_version": 1, "batch_id": "uuid", "sent_at": "2026-12-26T10:00:00Z",
 "events": [{"event_id": "uuid", "event_type": "auth.logon_failed", "occurred_at": "…Z",
   "source": {"channel": "Security", "event_code": 4625, "record_id": 229977},
   "collection_method": "eventlog", "synthetic": false, "data": {"target_user": "alice", "logon_type": 3}}]}
```

Response: `{"accepted": [ids], "duplicates": [ids], "rejected": [{"event_id": "…", "code": "invalid_field"}]}`

- **There is no `device_id` in the body.** The server takes it from the credential. An unknown field is an error.
- Unique key is `(device_id, event_id)`. A global unique `event_id` would let one device suppress another device's events.

| Response | Agent action |
|---|---|
| 200 | Delete accepted, duplicate and rejected IDs; count the rejected ones |
| 413 | Halve the batch and retry; drop a single event that is still too large, and count it |
| 429, 502, 503, 504, network error | Keep the queue. Wait `Retry-After` plus jitter, otherwise random between 0 and min(300 s, 2 s x 2^n) |
| 401, 403 | Stop sending, keep the queue, show "revoked", retry every 15 minutes |
| 400, 422 | Do not loop. Quarantine the batch, log its ID, continue |
| TLS failure | Keep the queue; never fall back to HTTP or unverified TLS |

### Settings (starting values, [Inference])
- Batch: 500 events, 1 MB uncompressed, or 5 s, whichever comes first. Server limits: 1 MB compressed, 5 MB decompressed, 1,000 events.
- Queue: 100,000 rows or 200 MB. When full, drop lowest-priority oldest first and report the count. Never drop 1102, 4720, 4732, 7045 or Defender events before the rest.
- Event ID: UUIDv5 over `device_id | channel | record_id | SystemTime | event_code`, so re-reading the log gives the same ID. Use `uuid.uuid7()` (available in 3.14, [Tested]) for events with no log record.
- Heartbeat every 60 s; offline after 180 s. Fields: agent version, queue depth, oldest queued age, dropped and rejected counts, health per collector, command-line mode.
- Clock skew: always send UTC. The server stores `occurred_at`, `sent_at` and `received_at`; it flags a difference above 5 minutes between `sent_at` and `received_at` and never rewrites the original time.
- Log: rotating JSON file, 5 x 5 MB. Never log tokens, event bodies or command lines.
- Credential: machine-scope DPAPI in `%ProgramData%\ThreatLens\`, with an ACL limited to SYSTEM and Administrators. **The ACL is the real control.** User-scope DPAPI fails if an administrator enrols interactively and the agent later runs as SYSTEM.

### Running mode

| Mode | Use | Notes |
|---|---|---|
| Elevated console | **v0.1 demo** | Visible, easy to debug |
| Scheduled task at startup | v0.1 stretch | No extra binary; runs without a logged-in user |
| pywin32 service | v0.2 | pywin32 ships the needed `pythonservice.exe`; needs stop handling and recovery settings |
| WinSW | v0.2 alternative | [2.15.0 is the latest stable](https://github.com/winsw/winsw/releases/latest); [3.x is still pre-release](https://raw.githubusercontent.com/winsw/winsw/v3/README.md) |
| NSSM | Avoid | [Latest release 2.24 is from 2014-08-31](https://nssm.cc/download) |

An agent running as SYSTEM must be installed where ordinary users cannot write (Program Files). Otherwise any local user could replace it and gain SYSTEM rights.

### Gaps
- Whether CPython privately patched its 3.50.4 SQLite copy is unknown. The single-writer design avoids the trigger condition either way. Assert `sqlite3.sqlite_version` in the Windows CI job.

## 6. Enrolment and authentication

### Takeaway
Use a one-time enrolment token exchanged for an opaque, random, per-device bearer credential over verified TLS. It is the simplest option that is revocable and rotatable. The threat left open is theft of the credential: whoever holds it can impersonate that one device until it is revoked.

### Cited Findings
- Non-guessable strings need a cryptographically secure generator and at least 128 bits of entropy; UUIDs do not meet this. — [ASVS V11.5.1](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)
- TLS clients must validate certificates (V12.3.2) and must not fall back to unencrypted traffic (V12.2.1). V12.2.2 asks for publicly trusted certificates on external services, so a private development CA is a documented exception. — [ASVS 5.0.0](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv)
- [Tested] `httpx2` with `ssl.create_default_context(cafile="dev-ca.pem")`:

| Case | Result |
|---|---|
| Development CA, correct host name | 200 |
| Different CA | Rejected |
| Right CA, wrong host (`127.0.0.1` for a `localhost` certificate) | Rejected |
| Default trust store, private CA | Rejected |

### Options compared [Inference]

| Scheme | Stops | Does not stop | Cost | Verdict |
|---|---|---|---|---|
| **Opaque bearer over TLS** | Guessing, cross-device spoofing, use after revocation | Reuse of a stolen token | Lowest; one indexed lookup | **v0.1** |
| HMAC-signed request + timestamp + nonce | Capture and replay of one request; tampering past TLS | Theft of the key from the endpoint. The server must hold a usable key, not just a hash | Canonicalisation bugs, nonce store, clock dependence | v0.2 if TLS ends at an untrusted proxy |
| Short-lived JWT + refresh | Long use of a stolen access token | Theft of the refresh credential, which must still be stored | Two credentials, more states; revocation is delayed | No gain here |
| mTLS | Token leakage in logs; replay without the key | Theft of an exportable software key | Needs a CA, issuing, renewal and proxy setup | v0.2+ |

No scheme stops an administrator on a compromised endpoint from sending false events. Say this in the report.

### Exact flow
1. An admin clicks "Add device". `POST /api/v1/devices/enrolment-tokens` returns `tle_<43 chars>` **once** (`secrets.token_urlsafe(32)`, 256 bits). The database keeps its SHA-256, creator, `expires_at` (15 minutes) and `used_at`.
2. On the endpoint: `threatlens-agent enrol --server https://host --ca-file dev-ca.pem`. The token is typed at a hidden prompt. **Never pass it as an argument**, because event 4688 could log it.
3. `POST /api/v1/agent/enrol` sends the token, host name, OS version, agent version and consent version. Limit to 5 per minute per IP. All failures return the same generic 401.
4. The server consumes the token atomically: `UPDATE … SET used_at = now() WHERE token_hash = :h AND used_at IS NULL AND expires_at > now() RETURNING id`. In the same transaction it creates the device and credential, and writes an audit record.
5. The response returns `device_id` and `tld_<credential_id>_<secret>` once. The server stores only the SHA-256 of the secret. A fast hash is suitable because the secret is random and 256 bits long; use a password hash for human passwords.
6. The agent stores it with DPAPI and sends a first heartbeat.
7. For each request: look up `credential_id`, compare with `hmac.compare_digest`, check that it is not revoked, then set the device from the credential. Its only scope is `agent:write` (events, heartbeat, rotate). It cannot call any dashboard endpoint, and user JWTs cannot call agent endpoints.
8. Rotation: `POST /api/v1/agent/credential/rotate` issues a new secret. The old one ends at the first successful use of the new one, or after 24 hours.
9. Revocation: an admin action takes effect on the next request, because every request checks the database. Re-enrolling needs a new token.
10. If the enrolment response is lost, the token is already spent. The admin issues a new one and deletes the unused device.

**Development TLS:** create a private CA (for example with `mkcert` or a short script), issue a certificate with the correct names, and pass `--ca-file`. Offer no `--insecure` flag. Refuse `http://` except for loopback, and only with an explicit development setting.

### Gaps
- `truststore` (0.10.5) could use the Windows certificate store instead of `--ca-file`. I did not test it.

## 7. Packaging and the Windows build

### Takeaway
Target Python 3.14, build a PyInstaller **onedir** ZIP on GitHub's `windows-latest`, and publish it unsigned with a SHA-256. Keep the frontend download disabled until such a file exists.

### Cited Findings

| Tool | Latest | Python 3.14 | Note |
|---|---|---|---|
| [PyInstaller](https://pypi.org/pypi/pyinstaller/json) | 6.22.3 (2026-09-12) | Yes (`<3.16`) | win_amd64 wheel exists. **Recommended** |
| [Nuitka](https://pypi.org/pypi/nuitka/json) | 4.4.4 (2026-12-17) | Classifiers include 3.14 and 3.15 | Source only; compiles C; PyPI lists AGPLv3 |
| [cx_Freeze](https://pypi.org/pypi/cx_Freeze/json) | 8.8.0 (2026-12-14) | Yes (`>=3.11,<3.16`) | Reasonable alternative |

- PyInstaller output is specific to the OS and Python version it runs on, so a Linux machine cannot produce the Windows build. — [PyInstaller operating mode](https://pyinstaller.org/en/stable/operating-mode.html)
- PyInstaller warns **not to run a onefile executable as administrator** on Windows, because files in its temporary folder could be tampered with. — [PyInstaller operating mode](https://pyinstaller.org/en/stable/operating-mode.html). The agent needs elevation, so onedir is required.
- `windows-latest` is Windows Server 2025. — [runner-images](https://github.com/actions/runner-images). That image's document lists Python 3.14.11. — [image contents](https://github.com/actions/runner-images/blob/main/images/windows/Windows2025-VS2026-Readme.md)
- Hosted Windows runners run as administrator with UAC disabled, and standard runners are free for public repositories. — [GitHub docs](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
- Python 3.14 is supported until October 2030; 3.15 is also out (3.15.3). — [endoflife.date](https://endoflife.date/python)
- Antivirus false positives are a known PyInstaller issue. Maintainers attribute them mainly to the shared bootloader and advise reporting to the vendor and signing. — [PyInstaller group](https://groups.google.com/g/pyinstaller/c/wRz00GKw4cA/m/V2cZLBAZAwAJ)
- Microsoft Artifact Signing's Public Trust certificates are limited to **individual developers in the US or Canada** and organisations in listed countries (India is not listed). — [Artifact Signing](https://learn.microsoft.com/en-us/azure/artifact-signing/quickstart). Plan for an unsigned v0.1.

### Inferences
- **The Windows CI runner is the best answer to "no Windows machine".** It is a disposable, elevated Windows host. An integration job can enable auditing, create a throwaway user, cause a failed logon, create a task and a service, and assert that the agent emits 4625, 4698, 4720 and 7045. It can upload the resulting XML as fixtures. It is Server 2025, not Windows 11, so one final check on a Windows 11 VM is still needed.
- Two CI jobs: `ubuntu-latest` runs pure tests, mypy with `--platform win32` and replay end-to-end; `windows-latest` runs collector tests and the build.
- Do not disable Defender or add exclusions to get around a false positive. Submit it to Microsoft or run from source during the demo.
- `downloads.ts` lists the agent as `available` with an empty URL. Set the URL only when a CI artifact and hash exist.

### Gaps
- I did not build an executable, so size, start-up time and Defender's reaction are unknown.

## 8. Demo without Windows

### Takeaway
Build a seeded generator that writes labelled JSONL scenarios, and a `replay` collector that feeds the **same** outbox and transport as the real agent. The server should treat replayed devices as an ordinary enrolled device whose events are marked synthetic.

### Cited Findings

**EVTX parsers**

| Package | Status | Licence |
|---|---|---|
| [evtx (pyevtx-rs)](https://pypi.org/pypi/evtx/json) | 0.19.0 (2026-12-25), wheels for 3.14 | [Core library MIT](https://github.com/omerbenamram/evtx) |
| [python-evtx](https://pypi.org/pypi/python-evtx/json) | 0.8.1 (2025-05-02), pure Python | Apache-2.0 |

The `evtx` project reports that its Rust core is thousands of times faster than python-evtx, though the Python binding is slower than the core. — [evtx README](https://github.com/omerbenamram/evtx). This is the vendor's own benchmark. Use `evtx` as a test-only dependency.

**Public samples**

| Source | Licence | Advice |
|---|---|---|
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | GPL-3.0 | 278 `.evtx` files, last commit January 2023. Use locally; do not commit into this repository without checking licence compatibility |
| [Security-Datasets (OTRF)](https://github.com/OTRF/Security-Datasets) | MIT | Best licence for reuse |
| [hayabusa-sample-evtx](https://github.com/Yamato-Security/hayabusa-sample-evtx) | I found no licence file | Collects other repositories' files; warns of antivirus false positives. Do not redistribute |

- [Tested] A pure-Python normaliser parsed 8 files from EVTX-ATTACK-SAMPLES (134 events: 104, 1102, 4624, 4625, 4688, 4698, 4699, 4720, 4732, 4663, 5156, 7045) with no failures and 134 unique deterministic IDs. The `UserData` form of 1102 and 104 parsed correctly. XML with a DOCTYPE and truncated XML were rejected.
- [Tested] The same seed gave byte-identical output and a different seed gave different output.

**Windows test machines**
- Windows 11 Enterprise evaluation: 90 days, x64 and Arm64 ISOs. — [Evaluation Center](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise)
- Windows containers share the host's Windows kernel and use Windows Server-family base images, so they cannot run on the Linux Docker host. — [About Windows containers](https://learn.microsoft.com/en-us/virtualization/windowscontainers/about/). They are not a substitute for a Windows 11 endpoint.

### Generator design [Inference]
- Command: `python -m threatlens_sim generate --scenario brute_force_success --seed 42 --out sample-data/…`. Use one `random.Random(seed)` and a fixed base time. No `now()` and no `uuid4()`.
- Replay: `threatlens-agent replay file.jsonl --speed 60 --shift-to-now`. Shift every timestamp by one constant so gaps are preserved. `--speed 0` sends as fast as possible.
- **Event IDs on replay:** derive them from `(device_id, run_id, line number)`. A default run ID based on the file makes accidental repeats idempotent; `--new-run` allows a fresh demo.
- **Labels** go in a separate file, `brute_force_success.labels.jsonl`: `{"line": 57, "scenario": "…", "malicious": true, "expected_rule": "…"}`. They are never sent. A test asserts that no payload key contains `label`, `malicious` or `scenario`.
- **Marking:** `synthetic: true` on each event, host names such as `SIM-WIN-01`, documentation IP ranges (192.0.2.0/24, 198.51.100.0/24), and a visible "Synthetic" badge in the UI. The device is created with type `simulator`, and the server refuses `synthetic: false` from it. The detection engine must not read this flag, or the evaluation is invalid.

| Scenario | Content | Expected outcome |
|---|---|---|
| `baseline` | 7 days, 3 users, working hours, a few innocent failed logons | No high alerts; trains the model |
| `brute_force_success` | 30 x 4625 in 5 minutes from one IP, then 4624 type 3 | Failed-logon rule, then success-after-failures at higher severity |
| `persistence` | 4720, 4732 to Administrators, 7045 from a user-writable path, 4698 | Several alerts grouped into one incident |
| `log_clearing` | 1102 and 104, then a collection gap | One high alert |
| `noisy_benign` | Software update: several 7045 and 4698 from Program Files | Measures false positives |

### Safe real events on an owned, snapshotted VM (untested)

| Event | Command |
|---|---|
| 4720, 4732 | `net user tl_test * /add`, then `net localgroup Administrators tl_test /add` |
| 4625 | `net use \\localhost\IPC$ /user:tl_test wrong-password` (repeat 6 times) |
| 4698 | `schtasks /create /tn TL_Test /tr "cmd.exe /c exit 0" /sc once /st 23:59` |
| 7045 | `sc.exe create TL_Test binPath= "C:\Windows\System32\cmd.exe /c exit 0" start= demand` (never started) |
| 1102 | `wevtutil cl Security` (**snapshot VM only**) |
| Clean up | `net user tl_test /delete`, `schtasks /delete /tn TL_Test /f`, `sc.exe delete TL_Test`, restore audit policy, revert the snapshot |

No malware, exploit tools or credential dumping are needed for any v0.1 scenario.

**Fixtures:** `wevtutil qe Security /q:"*[System[(EventID=4625)]]" /f:xml /c:5` on the VM or CI runner. Replace SIDs, host names, users and IPs before committing. Keep one fixture per event ID, plus malformed, oversized and non-English cases.

**VM choice:** on a Linux host, use KVM/virt-manager or VirtualBox with the evaluation ISO. Hyper-V only applies if a teammate has a Windows Pro machine. Use host-only or NAT networking.

### Gaps
- That these commands produce exactly the listed IDs on Windows 11 is expected, not verified. Defender events are covered by fixtures only.

## 9. Security verification

### Takeaway
Use OWASP API Security Top 10 **2023** as the test outline and selected ASVS **5.0.0** requirements as acceptance criteria. The most valuable single test is a pytest authorisation matrix over every route. Add stored-XSS and agent-abuse cases.

### Cited Findings
- **Standards:** the API Top 10 page shows 2023 with only 2019 as a prior edition; I found no newer one. — [OWASP API Top 10](https://api-security.owasp.org/editions/2023/en/0x11-t10)
- **ASVS:** 5.0.0 (May 2025) is the latest stable version. — [OWASP/ASVS](https://github.com/OWASP/ASVS). [Tested: counted from the official CSV] It has 345 requirements: 70 at L1, 183 at L2, 92 at L3.
- **OWASP Top 10 has a 2025 edition:** A01 Broken Access Control, A02 Security Misconfiguration, A03 Software Supply Chain Failures, A04 Cryptographic Failures, A05 Injection, A06 Insecure Design, A07 Authentication Failures, A08 Software or Data Integrity Failures, A09 Security Logging & Alerting Failures, A10 Mishandling of Exceptional Conditions. — [OWASP Top 10:2025](https://top10.owasp.org/2025/0x00_2025-Introduction)

### Checklist
ASVS IDs were checked against the [5.0.0 CSV](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv).

| Risk | ASVS | Concrete tests for ThreatLens |
|---|---|---|
| API1 Object-level authorisation | V8.2.2 | A viewer requests another user's device, alert or incident ID: 404. Device A's credential cannot read or write device B |
| API2 Authentication | V6.3.1, V9.1.1, V9.1.2, V9.2.1, V7.4.1 | Expired, wrong-key and `alg: none` JWTs: 401. Enrolment token reused, expired, or used by two parallel requests: exactly one succeeds. Revoked credential: 401 on the next call |
| API3 Property-level authorisation | V8.2.3, V15.3.1, V15.3.3 | `risk_score`, `role`, `device_id` or `severity` in a request body: 422. Responses never contain hashes |
| API4 Resource consumption | V2.4.1, V5.2.1, V5.2.3 | Oversized body: 413. Gzip bomb: 413. 1,001 events: rejected. Flood: 429 with `Retry-After`. Page size is capped |
| API5 Function-level authorisation | V8.2.1, V8.3.1 | Matrix: every route x {anonymous, viewer, analyst, admin, device credential, revoked device}. The test fails if a route is missing from the matrix |
| API6 Sensitive flows | V2.4.1 | Repeated enrolment and login attempts are throttled and audited |
| API7 SSRF | — | No v0.1 endpoint fetches a user-supplied URL; assert none exists. Becomes critical when ZAP arrives |
| API8 Misconfiguration | V13.4.2, V3.4.3, V16.5.1, V12.2.1 | Errors contain no stack trace. CORS lists exact origins. CSP present. Debug off. Database port not exposed |
| API9 Inventory | V13.4.5 | Every route is under `/api/v1` and in OpenAPI; docs are disabled outside development |
| API10 Unsafe consumption | V2.2.1, V1.5.1 | Agent data is treated as untrusted; strict schemas; XML with DTDs is rejected in the agent |

**Agent abuse cases**

| Case | Expected result |
|---|---|
| Stolen device token | Can only write as that device. No read or dashboard access. Revocation works at once. Use from a new IP is shown to the admin |
| Spoofing another device | Body `device_id` rejected with 422; identity comes only from the credential |
| Same `event_id` from two devices | Both stored |
| Replay of a captured batch | 200, all listed as `duplicates`; no new alerts and no change in risk |
| Flooding | Per-device 429; other devices are unaffected |
| Oversized or malformed input | One bad event is rejected, the rest accepted. NUL bytes, lone surrogates, 1 MB strings, deep nesting, NaN and far-future dates never cause a 500 |
| Gzip bomb | [Tested] 194 KB expanded to 200 MB. Bounded streaming decompression with a 5 MB limit returned 413 |
| **Stored XSS** | Service name `<img src=x onerror=alert(1)>` and `javascript:` text appear as plain text in the dashboard, alert detail and any export (V3.2.2, V1.2.1). ESLint bans `dangerouslySetInnerHTML`. Playwright asserts no dialog opens |
| CSV or log injection | Values starting with `=`, `+`, `-` or `@` are neutralised in exports; newlines are escaped in logs (V16.4.1) |
| Backdated events | Stored but flagged for clock skew; they must not close or hide an incident |
| Silenced agent | Missing heartbeat marks the device offline and raises a low alert |

### Tools

| Tool | Current | Use in v0.1 |
|---|---|---|
| pytest authorisation matrix | [pytest 9.2.0](https://pypi.org/pypi/pytest/json) | **Required**, every pull request |
| Schemathesis | [4.36.5](https://pypi.org/pypi/schemathesis/json) | Every pull request, in-process through [`from_asgi`](https://schemathesis.readthedocs.io/en/stable/guides/python-apps/). Keep all checks on, including `ignored_auth` |
| Ruff `S` rules | [0.17.8](https://pypi.org/pypi/ruff/json), [flake8-bandit rules](https://docs.astral.sh/ruff/rules/) | Every pull request |
| Bandit | [1.9.4](https://pypi.org/pypi/bandit/json) | Skip; Ruff `S` covers the common rules |
| pip-audit | [2.10.1](https://pypi.org/pypi/pip-audit/json) | Every pull request, and weekly |
| npm audit | Ships with npm | `npm audit --audit-level=high`, runtime dependencies first |
| Gitleaks | [8.30.1](https://github.com/gitleaks/gitleaks/releases) | Pre-commit and CI. Its author now calls it feature complete, with **security patches only**, and has moved to Betterleaks — [README](https://github.com/gitleaks/gitleaks) |
| Betterleaks | [2.0.3](https://github.com/betterleaks/betterleaks/releases/latest), MIT | Successor to watch; Gitleaks is still fine for v0.1 |
| ZAP baseline | [2.17.1](https://github.com/zaproxy/zaproxy/releases) | Before the demo. Spiders for 1 minute, then passive checks only. Image `ghcr.io/zaproxy/zaproxy:stable` — [docs](https://www.zaproxy.org/docs/docker/baseline-scan/) |
| ZAP API scan | Same image | Optional. It performs **active attacks** from the OpenAPI file — [docs](https://www.zaproxy.org/docs/docker/api-scan/). Run only on the local stack with a disposable database |

### Inferences
- Merge gate: matrix, Schemathesis, Ruff `S`, Gitleaks, pip-audit. Manual before the demo: ZAP baseline, XSS walkthrough, revocation test.
- Pin GitHub Actions to full commit hashes, given the Trivy action incident in section 10.
- Do not claim "ASVS compliant". Say "tested against N selected ASVS 5.0.0 requirements" and list them.

### Gaps
- None of these scanners was run against the repository; the backend has little code yet.

## 10. v0.1 versus v0.2+

### Takeaway
v0.1 is one Windows (or replayed) event path from start to finish. Each deferred item needs only a small seam that v0.1 already uses. Do not create empty folders, unused tables or stub adapters.

### Cited Findings
- **Trivy:** v0.77.0 (2026-12-01) is current. — [releases](https://github.com/aquasecurity/trivy/releases). In March 2026 attackers published a malicious Trivy 0.69.4 and moved most `trivy-action` tags to credential-stealing code (CVE-2026-33634). — [GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)
- **Prowler:** 5.55.0 requires Python `>=3.10,<3.14`, so it cannot share the project's 3.14 environment. — [PyPI prowler](https://pypi.org/pypi/prowler/json). It needs cloud credentials. — [Prowler docs](https://docs.prowler.com/getting-started/installation/prowler-cli)
- **Android:** security logs are available to device-owner apps. — [SecurityLog](https://developer.android.com/reference/android/app/admin/SecurityLog). Network logging needs a device owner, or a managed-profile owner on Android 12+. — [Network activity logging](https://developer.android.com/work/dpc/logging). An ordinary app cannot match the Windows agent.
- **ESP32:** Espressif recommends TLS for all external communication, and Secure Boot on production devices. — [ESP-IDF security overview](https://docs.espressif.com/projects/esp-idf/en/v6.1/esp32c3/security/security.html)
- **Neo4j:** Community Edition is GPLv3. — [neo4j GitHub](https://github.com/neo4j/neo4j). It is for single-instance deployments. — [Neo4j manual](https://neo4j.com/docs/operations-manual/current/introduction/)

### Boundary table [Inference, using the facts above]

| Item | Why deferred | Prerequisite | Seam v0.1 leaves |
|---|---|---|---|
| **ZAP as a product feature** | Attacks a target, so it needs proof of authorisation, SSRF controls and job isolation | Target ownership check, job queue, scan limits | None in the schema. Keep `/api/v1/agent/*` separate from user routes. Using ZAP to test ThreatLens itself is v0.1 |
| **Trivy** | Findings are not events: they have no time series and a different lifecycle | A `findings` table and a job runner; version pinned by digest | Alerts store `source_type` as text with a check constraint (`rule`, `ml`), extended later by migration |
| **Prowler** | Needs cloud accounts and credential storage, and a separate Python environment | Secrets management, container runner, a test cloud account | Same as Trivy |
| **Android** | Useful data needs device-owner enrolment; second language and app | A stable event contract, a test device | `devices.platform` (`windows`, `simulator`), namespaced `event_type`, versioned contract. Nothing Windows-only in the envelope; Windows fields stay in `source` and `data` |
| **ESP32 / IoT** | Hardware, firmware and key provisioning; no benefit to the main workflow | Stable enrolment, small-payload path | Gzip is optional and a batch of one event is valid. A device needs only HTTPS and a bearer token |
| **Neo4j** | With one host and few entity types, PostgreSQL joins and recursive queries are enough; Neo4j adds a second database to keep in sync | Several asset types and a query PostgreSQL handles poorly | Store host, user, IP and process as separate typed fields, not only inside text |
| **LLM explanations** | Sends sensitive data out; prompt injection through event fields; not deterministic; costs money | Redaction reviewed, evaluation set, user opt-in | Alerts store structured `evidence` JSON and `rule_id`. v0.1 creates explanations from a template in one function, `explain(alert) -> str` |

**In v0.1:** three event-log channels; polled connections; enrolment, revocation and rotation; outbox; heartbeat; replay with five scenarios; Windows CI job; authorisation matrix.

**In v0.2+:** Windows service and installer, auto-update, code signing, Sysmon, firewall rules, HMAC or mTLS, Linux agent, any remote response action.

**Not planned:** remote command execution, file collection, keylogging, hiding the agent. The agent has no inbound port and accepts no commands, so a compromised server cannot run code on endpoints.

### Suggested split for three parallel agents
1. **Contract first (shared):** the event schema, response codes and 10 JSON examples, merged before other work starts.
2. **Agent core (Linux-testable):** normaliser, redaction, outbox, transport, replay.
3. **Windows edge:** `eventlog_win.py`, `secrets.py`, setup script, CI job. The first milestone is a green `windows-latest` run.
4. **Backend ingestion and security tests** build against replay, so they never wait for Windows.

**Agent "done" criteria:** replay delivers every scenario with zero loss across a backend restart; no duplicate alerts after resending; the Windows CI job captures real 4625, 4698, 4720 and 7045 events; revocation stops ingestion on the next request; a secret planted in a command line never reaches SQLite or the server.

### Gaps
- Feature estimates and dates are not given; I had no basis for them.
- Deferred tools were checked for version, licence and requirements only. None was run.
