# Hybrid Detection Engine, Event Schema and Risk Scoring for ThreatLens v0.1

Conventions used below (checked 2026-12-26):
- **[Tested]** = run on the dev machine (Linux, 12 threads, Python 3.14.8) in a scratch venv; scripts were temporary, so the important code is reproduced here.
- **[Synthetic]** = result from data I generated. It shows model behaviour, not real-world accuracy.
- Everything under "Inferences" is a design recommendation or my own reasoning, not a sourced fact.

**Decisions in one view**

| Topic | Decision for v0.1 |
|---|---|
| Schema | Small custom schema, ECS-like names, `schema_version: "1.0"`, documented OCSF class mapping. Do not implement ECS or OCSF. |
| Rules | Sigma-shaped YAML subset over ThreatLens fields, own small in-memory engine. pySigma/rsigma only as dev/test checks. |
| ML | One global Isolation Forest, 15-minute per-host windows, about 10 features, 200 trees, `contamination="auto"`, score converted to an empirical percentile. |
| ML-only | May create an alert (max MEDIUM), never an incident by itself. |
| No model | Anomaly term is 0, `ml_status="unavailable"`, rules and risk keep working. |
| Risk | Noisy-OR evidence x context x mitigation, 0..100, bands 25/50/75. |
| ATT&CK | Use v20.2 IDs. **T1562.\* and T1070.001 are revoked**; use T1685.\*/T1686.\*. |

## 1. Event schema: ECS vs OCSF vs small custom schema

### Takeaway
ECS and OCSF are current and active but far too large for three agents building in parallel. Use a small custom envelope with typed optional objects, borrow ECS-style names, and keep a one-column OCSF mapping for future export.

### Cited Findings
- ECS latest release is v9.6.0 (2026-12-07), Apache-2.0 — [GitHub releases](https://github.com/elastic/ecs/releases). Its generated field list has 2,816 rows (counted) — [fields.csv v9.6.0](https://raw.githubusercontent.com/elastic/ecs/v9.6.0/generated/csv/fields.csv)
- ECS/OpenTelemetry: the 2023 announcement set the goal of "a single open schema that is maintained by OpenTelemetry" — [OpenTelemetry blog](https://opentelemetry.io/blog/2023/ecs-otel-semconv-convergence/)
- That merge is not visibly finished. ECS still releases separately, and Elastic's alignment page compares ECS 9.6.0 with semconv 1.44.0; my sum of its table is 113 matching, 36 equivalent, 9 related, 2 conflicting fields — [ECS OTel alignment](https://www.elastic.co/docs/reference/ecs/ecs-otel-alignment-overview). Semconv itself is at v1.46.0 (2026-12-14) — [semconv releases](https://github.com/open-telemetry/semantic-conventions/releases)
- OCSF current version is 1.10.0, with 1.11.0-dev in progress — [OCSF versions API](https://schema.ocsf.io/api/versions). It has 88 classes and 201 objects (counted) — [classes](https://schema.ocsf.io/api/classes), [objects](https://schema.ocsf.io/api/objects)
- The OCSF Authentication class alone has 84 attributes; the ones marked required include `time`, `user`, `metadata`, `type_uid`, `activity_id`, `category_uid`, `class_uid`, `severity_id` — [OCSF authentication](https://schema.ocsf.io/api/classes/authentication)
- **[Tested]** The draft Pydantic 2.14.4 model below validated all 1,658 events I could map from the EVTX-ATTACK-SAMPLES files with 0 errors. Median event JSON was 612 bytes, p95 751 bytes; the exported JSON Schema is about 8 KB — sample source: [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
- Event facts that shape the mapping: 4625 is logged on the computer where the attempt was made — [4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625). 4732 produces one event per added member — [4732](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732). The local Administrators group SID is `S-1-5-32-544` — [well-known SIDs](https://learn.microsoft.com/en-us/windows/win32/secauthz/well-known-sids)
- 4688 command lines are off by default, need the policy "Include command line in process creation events", and can contain passwords or private data — [command-line auditing](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing)
- 5156 (allowed connection) belongs to a subcategory Microsoft rates "High" volume, about one event per connection — [Filtering Platform Connection](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-filtering-platform-connection)

### Inferences

| Option | Size | Fit |
|---|---|---|
| ECS | 2,816 fields | Good names, too broad; convergence target still moving |
| OCSF | 88 classes, integer IDs | Best for exchange; verbose and hard to read in rules |
| **Custom** | about 12 envelope fields + 12 small objects | One Pydantic model is the contract for agent, backend, rules and ML |

**Contract (validated as shown; this is the file all three agents should share):**

```python
class M(BaseModel): model_config = ConfigDict(extra="forbid")

class Event(M):
    schema_version: Literal["1.0"] = "1.0"
    event_id: UUID                    # deterministic, set by agent (see below)
    time: AwareDatetime               # when it happened (UTC)
    observed_at: AwareDatetime        # when the agent read it; backend adds received_at
    platform: Literal["windows","android","linux","other"]
    category: Category                # enum below
    action: str                       # ^[a-z][a-z0-9_]{1,63}$, documented list
    outcome: Literal["success","failure","unknown"] = "unknown"
    device: Device                    # id, hostname
    source: Source                    # collector(eventlog|poll|android_api|import|synthetic),
                                      # provider, channel, code(str), record_id
    actor: User | None                # who did it: name, domain, sid, logon_id
    target_user: User | None          # who it was done to / who logged on
    auth: Auth | None                 # logon_type(int), status, sub_status
    process: Process | None           # pid, name, path, command_line, started_at,
                                      # parent{pid,name,path}
    group: Group | None               # name, sid
    service: Service | None           # name, path, start_type, account
    task: Task | None                 # name, command
    src: Endpoint | None              # ip, port, hostname
    dst: Endpoint | None
    network: Network | None           # protocol, direction, state
    control: Control | None           # product, setting, old_value, new_value, rule_name
    raw: dict | None                  # optional, size-capped, off by default
```

- `Category` enum: `authentication, account, process, service, scheduled_task, network, firewall, security_control, audit_log, script, app, agent`. Android later uses `app` (install, permission granted), `security_control`, `network`, `authentication`. No new envelope is needed.
- A validator requires the matching object per category (for example `process` requires `process`).
- **Versioning:** additive optional fields bump the minor version; renames or removals bump the major version. The backend should accept a set of known versions and return 422 for unknown majors.
- **Idempotency:** `event_id = uuid5(namespace, device_id|channel|record_id|time|code)`, so retries deduplicate through a primary key. Polled events have no record ID, so hash their identifying fields instead. In my sample run, 1,658 events gave 1,655 IDs; I did not investigate the 3 collisions (duplicate sample files are the likely cause).
- **Storage:** envelope fields as columns, the rest as JSONB.
- **Ground truth never goes in the event.** Keep evaluation labels in a separate table keyed by `event_id`, so they cannot leak into features or rules.

**Windows Event ID mapping**

| Event ID (channel) | category / action | Key source fields | OCSF class |
|---|---|---|---|
| 4624 / 4625 (Security) | authentication / `logon`, success / failure | TargetUserName, TargetUserSid, TargetLogonId, LogonType, IpAddress; Status and SubStatus on 4625 | 3002 |
| 4634, 4647 (Security) | authentication / `logoff` | TargetLogonId | 3002 |
| 4672 (Security) | authentication / `privileged_logon` | SubjectUserSid, PrivilegeList | 3002 |
| 4688 (Security) | process / `process_started` | NewProcessId (hex), NewProcessName, CommandLine, ProcessId (= parent), ParentProcessName | 1007 |
| 4720 / 4726 (Security) | account / `user_created` / `user_deleted` | TargetUserName, TargetSid | 3001 |
| 4732 (Security) | account / `group_member_added` | group = TargetUserName + TargetSid; member = MemberSid | 3006 |
| 4697 (Security), 7045 (System) | service / `service_installed` | ServiceName, ServiceFileName (4697) or ImagePath (7045) | 201004 |
| 4698 / 4702 (Security) | scheduled_task / `task_created` / `task_updated` | TaskName, TaskContent (XML) | 1006 |
| 1102 (Security), 104 (System) | audit_log / `log_cleared` | who cleared it | 1008 |
| 4719 (Security) | audit_log / `audit_policy_changed` | subcategory, change | 1008 |
| Firewall log 2004/2071/2097 | firewall / `rule_added` | rule name, ApplicationPath, Action | 5019 |
| Firewall log 2002/2003/2082/2083 | firewall / `setting_changed` | profile, setting, value | 5019 |
| Defender 5001, 5010, 5012 | security_control / `protection_disabled` | feature | 5019 |
| Defender 5007 | security_control / `config_changed` | old value, new value | 5019 |
| Defender 1116 | security_control / `malware_detected` | threat name, path | 2004 |
| Agent polling (not an event) | network / `connection_observed` | local/remote IP and port, pid | 4001 |

Class IDs are from the [OCSF classes API](https://schema.ocsf.io/api/classes); the row assignments are mine.

Mapping pitfalls:
- In 4688, `ProcessId` is the **creator**, not the new process. PIDs are hex strings.
- 1102 stores its data under `UserData`, not `EventData`.
- Match the Administrators group by SID, not by name, because the name is localised.
- `IpAddress` is often `-` or loopback for local logons; map those to null.
- 7045 and 4697 can both describe one install. Deduplicate on device + service name + path within about 60 s.
- Parse `TaskContent` XML with a hardened parser (for example defusedxml).
- Redact secrets in `command_line` on the agent before upload.

### Gaps
- No official statement on when, or whether, ECS and OTel will fully merge.
- Firewall Event IDs differ between Windows 10 and 11. I took them from Sigma rule comments, not a Microsoft table. Confirm on the real test machine.
- Network, firewall, Defender and Android mappings were not tested against real events.

## 2. Rule engine: Sigma, pySigma or custom

### Takeaway
Write rules in a **strict Sigma subset** and evaluate them with a small custom engine. pySigma is healthy and works on Python 3.14, but it converts rules to queries and does not evaluate events in memory. A new library, rsigma, does evaluate in memory and is an excellent test oracle.

### Cited Findings
- Sigma specification: v2.1.0, GitHub release 2025-09-12 — [releases](https://github.com/SigmaHQ/sigma-specification/releases). The correlation document gives its own date as 2025-08-02 — [correlation spec](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html)
- Correlation types: `event_count`, `value_count`, `temporal`, `temporal_ordered`, plus `value_sum`, `value_avg`, `value_percentile`. Timespans are a number plus `s/m/h/d` — [correlation spec](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html)
- By default the rules referenced by a correlation do not generate their own hits; `generate` changes that — [spec source](https://raw.githubusercontent.com/SigmaHQ/sigma-specification/main/specification/sigma-correlation-rules-specification.md)
- pySigma 2.5.0 (2026-12-15), LGPL-2.1, Python >=3.11, active. It "parses and converts Sigma rules into queries" — [PyPI](https://pypi.org/project/pysigma/), [README](https://github.com/SigmaHQ/pySigma)
- pySigma pulls in runtime dependencies including google-re2, jq, jinja2, requests and diskcache-community — [PyPI JSON](https://pypi.org/pypi/pysigma/json)
- rsigma 0.31.0 (2026-12-12), MIT, Rust core with Python bindings and prebuilt Linux and Windows wheels (cp311-abi3). It evaluates and correlates events in-process — [PyPI](https://pypi.org/project/rsigma/)
- Zircolite (v4.12.0, 2026-12-25) is another active Sigma-based tool for logs, but it is not on PyPI under that name — [GitHub](https://github.com/wagga40/Zircolite). Pure-Python Sigma matchers I found on GitHub are tiny projects, e.g. [nsmithuk/sigma-rule-matcher](https://github.com/nsmithuk/sigma-rule-matcher) with 2 stars
- SigmaHQ rules are under the Detection Rule License 1.1, not MIT/GPL — [Sigma LICENSE](https://github.com/SigmaHQ/sigma/blob/master/LICENSE)
- **[Tested]** An 80-line prototype (field match, `contains/startswith/endswith/all`, and/or/not/`1 of`, event_count, value_count, temporal_ordered) was compared with rsigma on 1,658 real sample events: **0 disagreements on base rules**. Cost was about 20 us per event against 3 us for rsigma. pySigma parsed all 11 documents in the rule file with no errors.
- **[Tested]** Sequence behaviour with rule "10 failures in 5 min, then success within 15 min":

| Synthetic sequence | Prototype | rsigma |
|---|---|---|
| 11 failures in 2 min, then success | burst + sequence fire | sequence fires |
| 9 failures, then success | nothing | nothing |
| 12 failures over 60 min | nothing | nothing |
| 10 failures, success 30 min later | burst only | nothing (burst hidden by `generate` default) |
| Success before failures | burst only | nothing (same reason) |

- **[Tested]** `yaml.safe_load("a: 1\na: 2")` silently returns `{'a': 2}`. A strict SafeLoader subclass rejected duplicate keys, an unknown selection name in `condition`, and a `!!python/object/apply` tag.

### Inferences

| Option | For | Against |
|---|---|---|
| pySigma at runtime | Official parser | Not an evaluator; extra dependencies |
| rsigma at runtime | Fast, correct, correlation included | Pre-1.0, very new, large Linux wheel (about 63 MB), hides the logic the project is graded on |
| **Custom subset engine** | Small, explainable in a viva, uses ThreatLens fields | Must be tested; correlation state is ours to manage |

**Recommendation:** custom engine in production code. In CI, parse every rule with pySigma and replay fixtures through rsigma to catch semantic mistakes. Because the files are valid Sigma, switching to rsigma later is cheap.

**Example rule file (this structure was tested):**

```yaml
title: Failed logon
id: 7a0c1f52-3c55-4a52-9b8e-000000000001
name: tl_failed_logon
status: experimental
logsource: {product: windows, category: authentication}
detection:
  selection: {action: logon, outcome: failure}
  condition: selection
level: informational          # building block: never alerts
---
title: Repeated failed logons
id: 7a0c1f52-3c55-4a52-9b8e-000000000003
name: tl_auth_001
status: experimental
tags: [attack.credential-access, attack.t1110.001]
correlation:
  type: event_count
  rules: [tl_failed_logon]
  group-by: [device.id, target_user.name]
  timespan: 5m
  condition: {gte: 10}
level: medium
custom:                       # ThreatLens extension
  confidence: 0.8
  suppress_for: 60m
---
title: Encoded PowerShell command
id: 7a0c1f52-3c55-4a52-9b8e-000000000010
name: tl_ps_001
status: experimental
tags: [attack.execution, attack.t1059.001, attack.stealth, attack.t1027.010]
logsource: {product: windows, category: process}
detection:
  img:
    action: process_started
    process.path|endswith: ['\powershell.exe', '\pwsh.exe']
  enc:
    process.command_line|contains: [' -enc ', ' -encodedcommand ', ' -ec ', ' -e ']
  condition: img and enc
falsepositives: [Management tools and installers that use encoded commands]
level: high
custom: {confidence: 0.85, suppress_for: 60m}
```
(The `tags` and `custom` blocks were added after the test run.)

**Loading and validation rules**
- SafeLoader subclass only; reject duplicate keys; cap file size (64 KB) and reject aliases.
- Validate with Pydantic (`extra="forbid"` on the parts we support); unknown modifiers or correlation types are load errors, not warnings.
- Leave the `re` modifier out of v0.1. It avoids ReDoS and keeps the engine small.
- Matching is case-insensitive, as in Sigma. A missing field never matches; `null` matches missing.
- Every rule needs at least one positive and one negative fixture, checked in CI.
- If a burst should alert *and* feed a sequence, set `generate: true` on the sequence rule. The prototype did not implement `generate`.
- Use event `time`, not arrival time, for windows, and accept bounded lateness (for example 10 min) because agents can sync late.
- In-memory correlation state is lost on restart. Rebuild it by replaying the last 15 minutes from PostgreSQL. This also means a single engine worker in v0.1.
- `event_count` fires on every event past the threshold, so suppression is mandatory.

### Gaps
- I could not confirm rsigma's project age or long-term backing; treat it as a test tool only.
- `value_count`, late events and restart replay were not tested.

## 3. Proposed v0.1 rules

### Takeaway
Twelve rules cover the requested behaviours. Two traps: ATT&CK reorganised its defence-evasion techniques in 2026, so most tutorials and AI-generated rules carry revoked IDs; and most rules stay silent unless the right audit policy is on.

### Cited Findings
- Current ATT&CK is v20.2 (2026-12-23) — [STIX index](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json), [updates page](https://attack.mitre.org/resources/updates/)
- v19 (28 April 2026) split Defense Evasion into **Stealth** and **Defense Impairment** — [April 2026 update](https://attack.mitre.org/resources/updates/updates-april-2026/)
- In the v20.2 STIX data these are revoked: T1562 and T1562.001 -> **T1685**; T1562.002 -> **T1685.001**; T1562.004 -> **T1686**; T1070.001 -> **T1685.005**. Every ID in the table below was checked as active in that file — [enterprise-attack-20.2.json](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.2.json)
- SigmaHQ already uses the new tags, e.g. audit log cleared is `t1685.005`, level high — [rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_audit_log_cleared.yml)
- SigmaHQ severity precedents: user creation is low, with managed local accounts as a false positive — [rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_user_creation.yml); added to local Administrators is medium, with legitimate admin work as a false positive — [rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_user_added_to_local_administrators.yml); Defender real-time protection disabled is high — [rule](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/windefend/win_defender_real_time_protection_disabled.yml)
- Audit subcategories, from the Microsoft event pages: 4624 Logon; 4625 Logon and Account Lockout; 4688 Process Creation; 4697 Security System Extension; 4698 Other Object Access Events; 4720 User Account Management; 4732 Security Group Management — [Microsoft auditing reference, 4688 example](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688)
- 4719 is always logged regardless of its subcategory setting — [4719](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4719). 1102 is generated every time the Security log is cleared — [1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)
- Defender events: 5001 real-time protection disabled, 5007 configuration changed, 5010 and 5012 scanning disabled, 5013 tamper protection blocked a change — [Defender event IDs](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus)
- **[Tested]** Nine of these rules ran on the real EVTX samples. Files with at least one hit: log cleared 26, temp-directory process 20, scheduled task 3, suspicious service 2, account created 1, admin group 1, encoded PowerShell 1. The two logon correlation rules were tested on synthetic sequences only, because the whole sample set contains a single 4625.

### Inferences
Severity and confidence are starting defaults. They are higher than SigmaHQ's for rules 4 and 5 because v0.1 targets a few stable endpoints, where these events are rare.

| ID | Rule | Logic | ATT&CK | Severity / conf. | Main false positives | Needs |
|---|---|---|---|---|---|---|
| TL-AUTH-001 | Repeated failed logons | 4625, >=10 in 5 min per device + user | T1110.001 | medium / 0.8 | Forgotten password, stale saved credential | Logon (failure) |
| TL-AUTH-002 | Password spraying | 4625, >=5 distinct users in 10 min per device + source IP | T1110.003 | high / 0.75 | Shared kiosk, misconfigured service | Logon (failure) |
| TL-AUTH-003 | Success after failures | TL-AUTH-001 then 4624 (types 2,3,7,10,11), same user, 15 min | T1110, T1078 | high / 0.85 | User finally remembers password | Logon (success + failure) |
| TL-ACCT-001 | Local account created | 4720 | T1136.001 | medium / 0.7 | IT setup, installers | User Account Management |
| TL-ACCT-002 | Added to local Administrators | 4732 with group SID S-1-5-32-544 | T1098.007 | high / 0.85 | Planned admin change | Security Group Management |
| TL-SVC-001 | Suspicious service install | 7045 or 4697 with user-writable path or script host | T1543.003 | high / 0.8 | Some updaters | 7045: none expected; 4697: Security System Extension |
| TL-TASK-001 | Suspicious scheduled task | 4698 running a script host or user-writable path | T1053.005 | medium / 0.7 | Updaters in AppData | Other Object Access Events |
| TL-LOG-001 | Event log cleared | 1102 or System 104 | T1685.005 | high / 0.95 | Imaging, maintenance | None |
| TL-PROC-001 | Process from temp/public directory | 4688 path in Temp or Public | T1204.002 | medium / 0.5 | Installers (very common) | Process Creation |
| TL-PS-001 | Encoded PowerShell | 4688, powershell/pwsh + encoded flag | T1059.001, T1027.010 | high / 0.85 | Management tooling | Process Creation **and** command-line policy |
| TL-DEF-001 | Defender protection disabled | 5001, 5010, 5012 | T1685 | high / 0.9 | Another antivirus installed | None (Defender log) |
| TL-FW-001 | Firewall profile disabled or risky allow rule | Setting change to off, or inbound allow rule for a user-writable path | T1686.003 | medium / 0.7 | App installers, games | None expected (Firewall log) |

- Cheap 13th rule if time allows: 4719 audit policy changed, T1685.001, high.
- The agent should report its effective audit policy, and the dashboard should show each rule as `active` or `blind`. A silent rule must not look like a healthy one.
- Do not alert on every 7045 or every 4698; the path filter is what makes them usable.
- The 26 log-cleared files probably reflect lab operators clearing logs before recording, not attacker behaviour. Do not count them as detections in the report.

### Gaps
- TL-AUTH-002, TL-DEF-001 and TL-FW-001 were not run against any event.
- "None needed" for 7045, 104, and the firewall and Defender logs is my understanding of Windows defaults, not a page I fetched. Check on the test machine.
- Thresholds are starting values, to be tuned on the team's own benign baseline.

## 4. Isolation Forest design

### Takeaway
Score **one row per host per 15-minute window**. Use a compact feature set, keep `contamination="auto"`, and turn `-score_samples` into a percentile against held-out normal windows. The model is a weak supporting signal: it saturates, and it is blind to any feature that never varied in training.

### Cited Findings
- `score_samples`: "The lower, the more abnormal." `decision_function = score_samples - offset_`; negative means outlier. `predict` returns +1 inlier, -1 outlier — [scikit-learn 1.10 IsolationForest](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html)
- `contamination="auto"` sets `offset_` to -0.5; a float moves the offset so that share of the training data is flagged. `max_samples="auto"` is `min(256, n)`; `n_estimators` defaults to 100 — [same page](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html)
- Scoring does not use the constructor's `n_jobs`; for about 1,000 samples or fewer, no parallelism may be faster — [same page](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html)
- The original paper uses a sub-sample of 256, says sub-sampling reduces swamping and masking, and says scores very close to 1 indicate anomalies — [Liu, Ting, Zhou 2008](https://cs.nju.edu.cn/zhouzh/zhouzh.files/publication/icdm08b.pdf)
- **[Tested] [Synthetic]** Speed with 15 features:

| Trees | Fit (200 to 20,000 rows) | Score one row (median) | joblib file | skops file |
|---|---|---|---|---|
| 100 | 64-130 ms | 3.5-5.4 ms | about 0.3 MB | about 3.4 MB |
| 300 | 180-416 ms | 10-19 ms | about 1.0 MB | about 10 MB |

- **[Tested] [Synthetic]** `contamination` does not change `score_samples` at all; it only moves the threshold. With `"auto"`, `predict` flagged **17%** of purely normal windows. Do not use `predict()` directly.
- **[Tested] [Synthetic]** Blind spot: a feature that was constant (0) in training can jump to 50 and the score is *identical* (-0.4320 both times).
- **[Tested] [Synthetic]** Saturation: 25 failed logons scores 0.537 and 2,500 scores 0.541.
- **[Tested] [Synthetic]** Feature choice matters (800-window baseline, 10 seeds). Recall is at the calibration 99th percentile:

| Attack type | 15 features: AUC / recall | 10 core features: AUC / recall |
|---|---|---|
| Brute force | 0.988 / 0.42 | 0.999 / 1.00 |
| Off-hours activity | 0.980 / 0.23 | 0.980 / 0.34 |
| Beaconing | 0.833 / 0.02 | 0.673 / 0.02 |
| Subtle (3 new processes) | 0.807 / 0.02 | 0.869 / 0.07 |

- **[Tested]** SHAP 0.54.1 TreeExplainer works on Python 3.14 and took about 3.5 ms per row. It adds pandas and tqdm among others — [PyPI](https://pypi.org/pypi/shap/json)
- **[Tested] [Synthetic]** 6 of 15 features had a median absolute deviation of 0, so a plain robust z-score divides by zero.

### Inferences
**Why windows, not events:** almost all the PDF's features are counts or ratios, which only exist over a window. Rules handle single events in near real time; ML adds the "this quarter hour is odd for this host" view. Use tumbling 15-minute windows aligned to the clock, made configurable (5 min for demos, with its own model). ML latency is therefore up to 15 minutes plus processing. Skip windows where the agent was offline.

**PDF features against Windows endpoint data**

| PDF feature | Verdict | v0.1 form |
|---|---|---|
| Failed-login count | Keep | `log1p(failed_logons)` |
| Successful-login count | Fold in | Used only in the ratio; noisy because of service logons |
| Requests per minute | **Replace** | Web concept; use `log1p(net_connections)` |
| Unique IP count | Replace | Remote destinations, not logon sources (optional `unique_dst_ips`) |
| Login hour | Keep, changed | `hour_sin`, `hour_cos` of the window's local time |
| New-IP indicator | Keep | `new_src_ip` (logons), `log1p(new_dst_ips)` |
| New-device indicator | **Replace** | Constant on a single endpoint; use `log1p(new_process_paths)` |
| Failed-request ratio | Replace | `failed / max(failed + success, 1)` |
| Session duration | **Defer** | Needs 4624/4634/4647 pairing; sleep and lock distort it |
| Connection frequency | Keep | Same as `net_connections`; polling misses short connections |

**Core 10:** `failed_logons, failed_logon_ratio, new_src_ip, hour_sin, hour_cos, unique_processes, new_process_paths, net_connections, new_dst_ips, privileged_logons`.
- "New" means not seen on that host in the last 30 days. This makes a global model partly host-aware.
- Exclude SYSTEM and service logons (type 5) from logon features.
- Cyclical hour: `sin(2*pi*h/24)`, `cos(2*pi*h/24)` with fractional `h`, so 23:59 and 00:01 are neighbours. This needs the device's time zone.
- Trees do not need feature scaling; `log1p` still helps because split points are drawn between the minimum and maximum.
- The core set was better for brute force but worse for beaconing. Decide on the team's own data, not on my synthetic numbers.

**Normalised score**

```python
raw = -model.score_samples(x)                 # higher = more anomalous
p   = np.searchsorted(calib_sorted, raw, side="right") / (len(calib_sorted) + 1)
A   = min(1.0, max(0.0, (p - 0.90) / 0.10))   # 0 below p90, 0.9 at p99
```
- `calib_sorted` comes from held-out **real** normal windows (the most recent 30%), not the training rows.
- The dead zone below p90 matters: percentiles of normal data are uniform, so using `p` directly would add risk to ordinary windows.
- p is a rank, **not a probability of attack**. Say so in the UI.

**Explanations:** show the top three features as "observed vs usual", e.g. "failed logons: 23 (typical 0, 95th percentile 2)". Rank by robust z with scale `max(1.4826*MAD, IQR/1.349, small floor)`. Also flag values outside the training range, which partly covers saturation and the blind spot. SHAP is affordable but optional; skip it in v0.1.

**Known weaknesses to state in the report:** blind to never-varying features, saturates, dilutes with irrelevant features, treats rare-but-benign as anomalous, ignores event order, drifts, and has no notion of intent.

### Gaps
- No real endpoint baseline exists yet, so real false-positive rates are unknown.
- I did not compare alternatives such as LOF or ECOD.

## 5. Cold start, training and persistence

### Takeaway
Start in rules-only mode, collect a short real baseline, and enable ML once there are at least 400 real windows. Synthetic data is good for tests and demos but should not calibrate the live threshold.

### Cited Findings
- **[Tested] [Synthetic]** Baseline size against stability (threshold set for a 1% false-positive rate, 10 seeds):

| Windows | Brute-force AUC | Actual FPR: mean (min-max) |
|---|---|---|
| 50 | 0.951 | 7.2% (1.3-15.1) |
| 100 | 0.958 | 4.6% (0.2-12.9) |
| 200 | 0.973 | 2.3% (0.2-5.6) |
| 400 | 0.990 | 2.0% (0.4-5.1) |
| 800 | 0.989 | 1.3% (0.6-2.1) |
| 2,000 | 0.988 | 1.2% (0.6-2.2) |

- **[Tested] [Synthetic]** Contaminated baseline: with 0 / 1 / 5 / 10 / 20% brute-force windows in training, recall at the training 99th percentile fell from 0.41 to 0.32 / 0.09 / 0.04 / 0.03. AUC only fell from 0.99 to 0.85. The ranking survives; the threshold does not.
- Pickle-based formats (including joblib) can execute code on load; scikit-learn says never load them from an untrusted source. skops avoids automatic code execution. There is "no supported way" to load a model from a different scikit-learn version, and a mismatch raises `InconsistentVersionWarning` — [scikit-learn model persistence](https://scikit-learn.org/stable/model_persistence.html)
- The same page advises storing a training-data reference, source code, dependency versions and a validation score with the model.
- **[Tested]** skops 0.16.0 round-trips an Isolation Forest with identical scores, **but refuses to load it by default**: `sklearn.tree._tree.Tree` is reported as untrusted. Its message explains that a malicious file could crash the process through out-of-range indices. Loading works with `trusted=["sklearn.tree._tree.Tree"]`.
- For context, Microsoft Sentinel's Fusion engine trains on 30 days of history — [Fusion](https://learn.microsoft.com/en-us/azure/sentinel/fusion)

### Inferences
**Model states**

| State | Condition | Anomaly term | ML confidence |
|---|---|---|---|
| `unavailable` | No model, load failure or version mismatch | 0 | 0 |
| `provisional` | Synthetic-only or fewer than 400 real windows | Shown, labelled | 0.5 |
| `ready` | >=400 real windows, >=100 held out for calibration, >=3 days covered | Full | 0.8 |

- 400 windows is 100 active host-hours: about four 8-hour days on three laptops.
- With no model, risk falls back to rules + context, the UI shows "ML: not trained", and nothing blocks. Never substitute a made-up anomaly score.
- **One global model** in v0.1. Per-host models would need weeks of data each. Move to per-host calibration first, then per-host models.
- **Baseline hygiene:** exclude windows with a MEDIUM+ rule alert unless an analyst marked it a false positive. Show the operator what was excluded.
- **Retraining:** manual button plus an optional weekly job on the last 14-30 days. Promote only if the calibration checks pass; keep the previous version for rollback. Do not retrain continuously, because an attacker could slowly teach the model.
- **Persistence:** skops file + SHA-256 in a `model_versions` row, plus `feature_names`, `feature_schema_version`, window size, Python/numpy/scikit-learn versions, seed, training range, sample counts, calibration array and status. On load: check the hash, versions, feature list, then use the single-item trusted list above. Any failure gives `unavailable`.
- A checksum detects corruption or a swapped file only if the database is trusted. Models must never be uploadable through the API.
- joblib is acceptable for a locally produced file, but skops costs little (3.4 MB at 100 trees) and is easier to defend in a security project.

### Gaps
- The 400-window gate comes from one synthetic generator. Re-check it with real data.

## 6. False-positive control

### Takeaway
Deduplicate and suppress by default, make allowlists narrow and expiring, and let ML-only anomalies raise at most a MEDIUM alert after persistence.

### Cited Findings
- Sommer and Paxson list a very high cost of errors, lack of training data, a semantic gap and evaluation difficulty as reasons ML intrusion detection is rarely used operationally — [Outside the Closed World, 2010](https://www1.icsi.berkeley.edu/pubs/networking/outsidethe10.pdf) (read through search extract; the PDF fetch timed out)
- Splunk's risk-based alerting raises an incident when an object's accumulated risk passes 100 in 24 hours, rather than on each detection — [Splunk ES default risk rules](https://docs.splunk.com/Documentation/ES/7.3.1/RBA/Usedefaultriskincidentrules) (search extract; page returned 403)
- **[Tested, arithmetic]** At a 1% window false-positive rate, one always-on host (96 windows a day) gives about 1 false flag per day. If 0.1% of windows are malicious, 80% recall and 1% FPR give a **precision of only 7.4%**.

### Inferences
- **Dedup key:** `(rule_id, device_id, main entity)`. While an alert is open, repeats raise `event_count` and `last_seen` instead of creating a new alert.
- **Suppression:** 60 minutes per key by default. Do not suppress if risk moves to a higher band. Always count what was suppressed.
- **Allowlist entry:** rule ID + exact conditions + reason + author + expiry (max 90 days), audit-logged. No global "ignore this host".
- **ML-only alert gate:** p >= 0.99 in at least 2 of the last 3 windows **and** at least two features outside their usual range. The result is an alert, never an automatic incident.
- **Analyst feedback:** `true_positive / false_positive / benign_expected` plus a note. v0.1 uses it for reports, baseline exclusion and suggested allowlists. It does not retrain the model automatically.
- A rule with >50% false positives over at least 20 closed alerts is flagged for tuning.
- Informational rules are building blocks and never alert.

### Gaps
- Suppression length and the 2-of-3 gate are untested judgement calls.

## 7. Risk scoring, correlation and promotion

### Takeaway
Combine evidence with a noisy-OR, scale by context, then subtract mitigations. The result is always 0..100, uses all seven PDF inputs, and splits into point contributions that add up exactly to the score.

### Cited Findings
- **Splunk:** a detection with impact 80 and confidence 70 gets a risk score of 56, consistent with impact x confidence / 100 — [How risk scores work](https://help.splunk.com/en/splunk-enterprise-security-7/risk-based-alerting/7.3/introduction/how-risk-scores-work-in-splunk-enterprise-security) (search extract; formula inferred from the example)
- **Elastic:** hourly 0-100 entity score from the last 30 days of open/acknowledged alerts, with criticality weights 0.5 / 1 / 1.5 / 2. Levels: <20 unknown, 20-40 low, 40-70 moderate, 70-90 high, >90 critical — [Elastic entity risk scoring](https://www.elastic.co/docs/solutions/security/advanced-entity-analytics/entity-risk-scoring)
- **Microsoft Defender:** incident priority 0-100 using severity, asset criticality, MITRE techniques, rarity and others; >85 is top priority, <15 low. It shows the factors behind the score — [incident queue](https://learn.microsoft.com/en-us/defender-xdr/incident-queue)
- **Microsoft correlation:** incidents merge on shared entities, artifacts, time frames and event sequences. The exact logic is proprietary, and closed incidents are not reopened — [Defender correlation](https://learn.microsoft.com/en-us/defender-xdr/alerts-incidents-correlation)
- **CVSS v4.0:** separates base severity from threat and environmental factors, including mitigations and asset criticality. Bands: 0.1-3.9, 4.0-6.9, 7.0-8.9, 9.0-10 — [CVSS v4.0 specification](https://www.first.org/cvss/v4-0/specification-document)
- **NIST SP 800-30 r1:** risk is a function of likelihood and impact; its matrix gives low risk when either is very low, even if the other is high — [SP 800-30 r1, Table I-2](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-30r1.pdf)

### Inferences
**Why not a weighted sum:** with addition, a critical internet-facing server scores high when nothing happened. Multiplying evidence by context follows the NIST idea: no evidence, no risk.

```python
SEV  = dict(none=0, informational=.10, low=.25, medium=.50, high=.75, critical=.95)
CRIT = dict(low=0, medium=.5, high=.75, critical=1)      # default: medium
EXP  = dict(isolated=0, internal=.5, internet=1)         # default: internal

def risk(sev, rule_conf, p, ml_conf, verified, inferred, crit, exp, mitigation):
    A   = min(1, max(0, (p - .90) / .10))
    r   = SEV[sev] * rule_conf                           # rule evidence
    a   = 0.60 * A * ml_conf                             # anomaly evidence
    k   = min(.50, .25*verified + .10*inferred) if (r or a) else 0
    L   = 1 - (1-r) * (1-a) * (1-k)                      # combined evidence
    ctx = 0.60 + 0.25*CRIT[crit] + 0.15*EXP[exp]         # 0.60 .. 1.00
    return 100 * L * ctx * (1 - min(.40, mitigation))
```

| PDF input | Where it enters |
|---|---|
| Rule severity | `SEV` |
| Anomaly score | `A` |
| Confidence | `rule_conf`, `ml_conf` |
| Relationships | `verified`, `inferred`: count of *distinct* related findings, not repeats |
| Asset criticality | `CRIT` |
| Exposure | `EXP` |
| Mitigations | `mitigation`: sum of confirmed controls, max 0.40 |

**Bands:** LOW <25, MEDIUM 25 to <50, HIGH 50 to <75, CRITICAL >=75.
**Example mitigations:** lockout policy active 0.15, action blocked by Defender 0.30, MFA on the account 0.15. Only count controls the system has verified.

**Worked examples [Tested]**

| # | Situation | r | a | k | L | ctx | mit. | **Score** |
|---|---|---|---|---|---|---|---|---|
| 1 | Failed-logon burst (medium, 0.8), p=0.97, ordinary laptop, lockout on | .400 | .336 | 0 | .6016 | .800 | .15 | **40.9 MEDIUM** |
| 2 | Success after failures (high, 0.9), p=0.99, 2 verified + 1 inferred links, high-value internet host | .675 | .432 | .50 | .9077 | .9375 | 0 | **85.1 CRITICAL** |
| 3 | ML-only, p=1.0, critical internet host (the ML-only maximum) | 0 | .480 | 0 | .4800 | 1.00 | 0 | **48.0 MEDIUM** |
| 4 | Audit log cleared (high, 0.95), no model yet, default asset | .7125 | 0 | 0 | .7125 | .800 | 0 | **57.0 HIGH** |
| 5 | New local account (medium, 0.7), isolated lab VM, no model | .350 | 0 | 0 | .3500 | .600 | 0 | **21.0 LOW** |

Point breakdown for example 2: rule +67.5, anomaly +14.0, relationships +9.2, context -5.7, mitigation 0 (rounded; exact values sum to the score). Show this list in the UI.

**Checked properties [Tested]** over 46,656 input combinations:
- Range 0 to 98.7, and no monotonicity violations: more evidence, criticality or exposure never lowers the score, and more mitigation never raises it.
- ML-only without relationships peaks at 48.0, so it cannot reach HIGH. With the maximum relationship bonus it can reach 74.0 (HIGH), never CRITICAL.
- On a default asset at confidence 0.9, rule severity alone gives low 18.0, medium 36.0, high 54.0, critical 68.4. Low, medium and high map to their own band; critical needs some context or corroboration.

All weights are expert defaults. Keep them in one versioned config, store `risk_version` and the breakdown with every alert, and run a small sensitivity check (+/-20% per weight, report how many alerts change band).

**Correlation: verified vs inferred**

| Type | Condition | Weight |
|---|---|---|
| **Verified** | Same device **and** the same hard identifier: logon ID, user SID, process ID + start time, service name + path, or an explicit sequence rule | 0.25 |
| **Inferred** | Same device within 30 minutes, or the same source IP or username text across devices within 60 minutes | 0.10 |

- Store relationships as rows: `(from, to, type, basis, evidence_event_ids, created_by_rule)`. Always display the type and basis.
- An ML anomaly in the same window as a rule alert already counts through `a`; do not count it again as a relationship.
- PostgreSQL rows are enough. networkx is not needed until attack-path analysis.

**Alert to incident.** Open an incident, or attach to an open one, when any of these holds:
1. Alert risk is >= 50.
2. Two or more alerts from *different* rules on one device within 60 minutes, at least one MEDIUM, with a verified relationship.
3. An analyst promotes it manually.

Otherwise it stays an alert. ML-only alerts need condition 2 or 3 unless relationships lift them to HIGH. Attach to an existing incident if it is not closed, shares the device or a hard identifier, and was active in the last 24 hours. Incident risk is the highest member risk, recalculated on each join. Never reopen closed incidents automatically; link to them.

### Gaps
- Elastic's exact aggregation formula is not in its documentation.
- No public benchmark exists for these weights. The PDF itself says weights should be evaluated experimentally.

## 8. Evaluation

### Takeaway
Use three separate test sets: real attack logs for rule correctness, a real benign baseline for false positives, and blind-written synthetic scenarios for the three-way comparison. Report results per set and never merge them into one headline number.

### Cited Findings

| Dataset | Content and size | Licence | Fit |
|---|---|---|---|
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | Real Windows attack logs, about 6 MB download; last push 2023-01 | GPL-3.0 | **Use** for rule tests; do not copy into the repo |
| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (Mordor) | Malicious and benign, about 830 MB repo; last push 2024-03 | Conflict: badge and GitHub say MIT, README footer says GPL-3.0 | **Use** selected scenarios |
| [LANL 2015](https://csr.lanl.gov/data/cyber1/) | 58 days, 1.65 billion events, 12 GB compressed, labelled red-team logons | Copyright waived | Optional: an authentication slice for ML |
| [CERT Insider Threat](https://api.figshare.com/v2/articles/12841247) | Synthetic; r1 is 87 MB, r4.2 is 4.8 GB, r6.2 is 23.8 GB | CC BY 4.0 | Skip; user-behaviour logs, not Windows events |
| [ADFA-LD / WD](https://research.unsw.edu.au/projects/adfa-ids-datasets) | System-call traces, Ubuntu 11.04 and Windows XP SP2 | Not found | Skip; wrong data type and era |

- **[Tested]** EVTX-ATTACK-SAMPLES holds 278 files and 7,840 readable events from 22 hosts. It is mostly Sysmon: 1,491 Sysmon process events against 42 Security 4688 events, **none with a command line**, and only **one** 4625. So a small Sysmon Event ID 1 adapter is needed to use it, and it cannot test brute-force rules.
- LANL includes failed authentications only for users who also had a success somewhere in the data — [LANL](https://csr.lanl.gov/data/cyber1/)
- A study of 30 papers from top security venues found common ML-evaluation pitfalls to be widespread — [Arp et al., USENIX Security 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/arp)

### Inferences
**Avoiding circular evaluation**
1. Freeze rules, thresholds, features and weights with a git tag **before** test scenarios are written.
2. A team member who has not seen the thresholds writes scenarios from ATT&CK technique descriptions, not from the rule files.
3. Draw parameters from ranges that straddle the thresholds (e.g. 3-40 failures over 1-60 minutes), so some attacks *should* be missed.
4. Include attacks that no rule covers, and hard benign cases: forgotten password, software install, night-time work, admin adding a user.
5. Use different generator settings and seeds for training and testing. Split by time and host, never by random rows.
6. Report real-log results separately, including techniques that were not detected.

**Suggested labelled set:** 3 hosts (real benign logs where possible, with written consent) over 7+ days; 60 attack episodes (6 scenario types x 10 variants); 60 hard-benign episodes. Each episode has `scenario_id, technique, host, start, end`, stored outside the events.

**Protocol**

| Item | Definition |
|---|---|
| Systems | Rule-only (`a=0`), ML-only (`r=0`), hybrid; same data, same code path |
| Unit | Host-window (15 min). Positive if it overlaps an attack episode |
| Prediction | Window has an alert at or above the operating point |
| Operating point | Chosen on a validation split, then fixed. Compare systems at a similar FPR, e.g. <=1% |
| Metrics | Precision, recall, F1, FPR = FP/(FP+TN), FNR = 1 - recall, plus false alerts per host per day |
| Episode recall | Share of attack episodes with at least one alert |
| Latency | Alert creation minus the first malicious event. Report median and p95 for detected episodes only, next to the miss rate |
| Uncertainty | At least 5 seeds; mean and range, or a 95% bootstrap interval resampled by episode |

- The ML-only gate in section 6 differs from "ML-only as a system". For the comparison, use the raw threshold and state this.
- Expect ML-only to lose on known patterns. Hybrid may gain recall at the cost of precision. Either is a valid result.
- Add PR-AUC for ML, because accuracy and ROC look flattering when attacks are rare.

**Safe wording**
- "On our synthetic scenario set, the hybrid configuration achieved recall X (95% interval ...) at FPR Y."
- "These results show behaviour under controlled conditions and do not estimate performance in production."
- "The model identifies deviation from a learned baseline; it does not identify attacks as such."
- Avoid: "detects zero-days", "99% accurate", "AI-powered detection of all threats".

### Gaps
- ADFA's licence and size could not be confirmed. The UNSW page is offline until 4 January 2027.
- I did not download Security-Datasets or LANL to test them.

## 9. Package versions and Python 3.14 support

### Takeaway
Everything needed installs from wheels on Python 3.14 for both Linux and Windows. pandas is not needed at runtime.

### Cited Findings
- **[Tested]** All of these installed on Linux with Python 3.14.8 using wheels only. For Windows (`win_amd64`, Python 3.14), pip resolved and downloaded wheels for all of them too; I did not run them on Windows.

| Package | Version (released) | Wheel | Use in v0.1 |
|---|---|---|---|
| [numpy](https://pypi.org/project/numpy/) | 2.5.5 (2026-11-15) | cp314 | Runtime |
| [scipy](https://pypi.org/project/scipy/) | 1.18.1 (2026-08-21) | cp314 | Runtime (scikit-learn needs it) |
| [scikit-learn](https://pypi.org/project/scikit-learn/) | 1.10.0 (2026-12-09) | cp314 | Runtime |
| [joblib](https://pypi.org/project/joblib/) | 1.6.0 (2026-08-31) | pure Python | Runtime (dependency) |
| [skops](https://pypi.org/project/skops/) | 0.16.0 (2026-09-24) | pure Python | Runtime |
| [PyYAML](https://pypi.org/project/PyYAML/) | 6.0.5 (2026-12-15) | cp314 | Runtime |
| [pandas](https://pypi.org/project/pandas/) | 3.1.2 (2026-11-30) | cp314 | Evaluation only |
| [ruamel.yaml](https://pypi.org/project/ruamel.yaml/) | 0.19.1 (2026-01-02) | pure Python | Not needed |
| [networkx](https://pypi.org/project/networkx/) | 3.7 (2026-09-21) | pure Python | Later (attack paths) |

- networkx 3.7 excludes Python 3.14.1 specifically (`!=3.14.1`); 3.14.8 is fine — [PyPI JSON](https://pypi.org/pypi/networkx/json)
- scikit-learn 1.10.0 does not list pandas as a required dependency — [PyPI JSON](https://pypi.org/pypi/scikit-learn/json)
- Dev-only tools that also installed: [pySigma](https://pypi.org/project/pysigma/) 2.5.0, [rsigma](https://pypi.org/project/rsigma/) 0.31.0, [evtx](https://pypi.org/project/evtx/) 0.19.0, [shap](https://pypi.org/project/shap/) 0.54.1.

### Inferences
- Window features are simple counts from SQL or plain Python, passed as a numpy array. All my model tests ran without pandas. The PDF lists pandas in the stack; keep it for notebooks and evaluation.
- PyYAML is enough. ruamel.yaml only helps if the app must edit rule files and keep comments.
- Pin exact versions, because a scikit-learn upgrade invalidates saved models. scikit-learn 1.10.0 is 17 days old; if a problem appears, pin the previous release and retrain.
- The ML packages belong in the backend only. The Windows agent needs none of them.

### Gaps
- No package was executed on Windows.
