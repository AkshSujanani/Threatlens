# Freeze the contract, then build ThreatLens

ThreatLens v0.1 should be a React dashboard and a FastAPI backend on PostgreSQL 18.7, with one separate worker process and a Python 3.14 Windows agent. The same agent code also replays synthetic events on Linux. Detection is 12 Sigma-style rules plus one global Isolation Forest, combined by a bounded risk formula. No Flutter, Neo4j, Redis, scanners or LLM belong in v0.1. Every backend package installs on Python 3.14 from binary wheels, and the frontend libraries work with React 19, TypeScript 6 and Vite 8, so versions are not the main risk. The main risk is the interface: the four research notes disagree on the event shape, field names, limits, collected events, deduplication and scope, and three agents building from them as written would produce parts that do not fit. This report settles each conflict in one contract, which must be committed before parallel work starts. Three things are not proven: nothing ran on Windows, nothing ran in Docker, and every machine-learning number comes from synthetic data. Docker refuses the current user and no PostgreSQL server is installed, so start development on the no-root PostgreSQL 18.7 binaries used in the backend tests (see Open decisions) and settle Docker access before Compose work.

**Evidence labels**

| Label | Meaning |
|---|---|
| **[T]** | Tested by a note's author on Linux with Python 3.14.8 or Node 24.24.0. No URL exists, so the notes file is named |
| **[R]** or a link | Read in the linked source |
| **[C]** | Checked while writing this report |
| No label | Design judgement |
| **R1 to R45** | This report's reconciliation of the notes, not a sourced finding |

**Notes files**, in `research_notes/ThreatLens prototype architecture plan/`: **FE** = `frontend_stack_and_auth.md`, **BE** = `backend_database_security.md`, **DET** = `detection_schema_risk_scoring.md`, **AG** = `windows_agent_and_testing.md`.

## Settled: one web client, one database, one worker, one agent

```
Windows agent  ─┐                                      ┌─ React SPA (polls)
                ├─ HTTPS + bearer ─> FastAPI <─ cookie ─┘
Replay (Linux) ─┘                      │ one transaction: events + ingest_batches
                                       v
                                 PostgreSQL 18.7
                                       ^
                                       │ claim batch (SKIP LOCKED + lease)
                               Worker: rules -> 15-min ML windows -> risk -> alerts -> incidents
```

| Decision | Choice | Rejected | Confidence | What would change it |
|---|---|---|---|---|
| Dashboard | Keep React 19 | Flutter (PDF) | High | The examiner requires Flutter, or an Android client enters scope |
| UI libraries | TanStack Query; Recharts, lazy-loaded, only for a real time chart | TanStack Table, react-hook-form, zod, ECharts, xyflow | High | A graph view (use `@xyflow/react`) |
| Routing | Declarative mode with a `RequireAuth` layout | React Router data mode; Router 8 | High | None expected in v0.1 |
| API types | FastAPI OpenAPI to orval 8.56.0 | openapi-typescript, hey-api | High | orval fails on the full contract |
| Live data | Polling: alerts 10 s, overview and devices 30 s | SSE, WebSocket | High | Alerts must appear in under 10 s (use SSE) |
| User session | HS256 JWT in an HttpOnly cookie, checked against a `sessions` row | localStorage, refresh tokens, stateless JWT | High | A mobile client |
| Python | 3.14 everywhere | 3.13, 3.15 | High | None expected |
| DB access | Sync SQLAlchemy, psycopg 3, plain `def` endpoints | Async | High | Hundreds of requests per second in real use |
| Database | PostgreSQL 18.7 only | PostgreSQL 19.0, Neo4j | High | Paths over about 5 hops, p95 over 500 ms, or about 1 M edges |
| Background work | One worker using a PostgreSQL table as its queue | `BackgroundTasks`, Celery, ARQ | High | Scheduled scan jobs (consider Procrastinate or PgQueuer) |
| Rules | Sigma YAML subset, own small engine | pySigma or rsigma at runtime | High | The rule set grows far beyond the subset |
| ML | One global Isolation Forest, 15-minute host windows | Per-event scoring, per-host models | Medium | Real baseline data shows poor separation |
| Risk | Noisy-OR evidence x context x mitigation | Weighted sum | Medium | A sensitivity test on real alerts |
| Windows events | pywin32 `EvtSubscribe` with a bookmark | `Get-WinEvent`, psutil polling, Sysmon | Medium (never run on Windows) | A failing Windows CI job (fall back to `wevtutil`) |
| Agent identity | One-time token, then an opaque bearer credential | HMAC signing, mTLS, agent JWT | High | TLS ends at an untrusted proxy |
| Packaging | PyInstaller onedir, unsigned, built on `windows-latest` | onefile, Nuitka | Medium (never built) | Defender blocks it (run from source) |

## Pinned versions: all install on Python 3.14, two npm defaults break the frontend

BE installed about 27 direct backend packages with `--only-binary=:all:` and `pip check` was clean [T, BE]. DET and AG resolved Windows `win_amd64` wheels but ran none of them. Pin exact versions in `uv.lock` and `package-lock.json`.

**Backend and worker**

| Package | Version | Python 3.14 status | Why | Trap |
|---|---|---|---|---|
| Python | `>=3.14,<3.15` | Host 3.14.8, image `python:3.14.11-slim-trixie` | [Bug fixes until 2027-10](https://endoflife.date/api/python.json) | Types used by Pydantic, FastAPI or `Mapped[]` must be real imports, never `TYPE_CHECKING` only [T]. Disable Ruff `TC` rules in `backend/` |
| [fastapi](https://pypi.org/pypi/fastapi/json) | 0.168.5 | Classifier yes | API | Changes weekly. Pin exactly |
| [starlette](https://pypi.org/pypi/starlette/json) | 1.11.2 | Yes | Dependency | `TestClient` wants `httpx2` |
| [uvicorn](https://pypi.org/pypi/uvicorn/json) | 0.58.0 | Yes | Server | Never set `--forwarded-allow-ips '*'` |
| [pydantic](https://pypi.org/pypi/pydantic/json) | 2.14.4 | cp314 wheel | Contract | |
| [pydantic-settings](https://pypi.org/pypi/pydantic-settings/json) | 2.16.4 | Yes | Config and secret files | |
| [sqlalchemy](https://pypi.org/pypi/sqlalchemy/json) | 2.1.10 | cp314 wheel | Database access | 2.1 is a new series; older examples differ |
| [psycopg + psycopg-binary](https://pypi.org/pypi/psycopg/json) | 3.3.11 | cp314 wheel | Driver | |
| [alembic](https://pypi.org/pypi/alembic/json) | 1.20.1 | Yes | Migrations | One owner, one head |
| [pwdlib\[argon2\]](https://pypi.org/pypi/pwdlib/json) | 0.4.2 | Yes | Argon2id | 64 MiB per hash. Limit to 4 at once |
| [pyjwt](https://pypi.org/pypi/pyjwt/json) | 2.15.1 (floor 2.15.0) | Yes | Session token | Accepted a 5-character key with only a warning [T]. Require 32+ bytes |
| [limits](https://pypi.org/pypi/limits/json) | 5.8.0 | Yes | Rate limiting | Counts per process. Run one API process |
| [structlog](https://pypi.org/pypi/structlog/json) | 26.1.0 | Yes | JSON logs | |
| [scikit-learn](https://pypi.org/project/scikit-learn/) | 1.10.0 | cp314 wheel | Isolation Forest | An upgrade invalidates saved models |
| [numpy](https://pypi.org/project/numpy/) / [scipy](https://pypi.org/project/scipy/) | 2.5.5 / 1.18.1 | cp314 wheels | ML | |
| [skops](https://pypi.org/project/skops/) | 0.16.0 | Yes | Safer model files | Needs `trusted=["sklearn.tree._tree.Tree"]` [T] |
| [PyYAML](https://pypi.org/project/PyYAML/) | 6.0.5 | cp314 wheel | Rule files | `safe_load` silently accepts duplicate keys [T] |
| PostgreSQL | `postgres:18.7-trixie` | n/a | [Supported to 2030-11](https://www.postgresql.org/versions.json) | Mount [`/var/lib/postgresql`](https://github.com/docker-library/docs/blob/master/postgres/README.md), not `.../data`. `latest` is now 19 |
| Caddy | `caddy:2.11.9` | n/a | HTTPS for the demo | Never run in this research |

Leave out `python-jose` ([critical flaw, no fix](https://github.com/advisories/GHSA-3qf3-8w2g-rqmx)), `orjson` ([open advisories](https://pypi.org/pypi/orjson/json)), `httpx`, `slowapi`, `passlib` and runtime `pandas`.

**Agent**

| Package | Version | Python 3.14 status | Trap |
|---|---|---|---|
| [pywin32](https://pypi.org/pypi/pywin32/json) | 312 | cp314 wheel, unrun | Windows only; mark the dependency `sys_platform == "win32"` |
| [psutil](https://pypi.org/pypi/psutil/json) | 7.2.2 | abi3 wheel | A 5 s poll saw 0 of 49 short processes [T, Linux] |
| [httpx2](https://pypi.org/project/httpx2/) | 2.18.2 | Yes | Use it in backend tests too |
| pydantic-settings | 2.16.4 | Yes | |
| [pyinstaller](https://pypi.org/pypi/pyinstaller/json) | 6.22.3 | Yes | Use onedir. Its docs [warn against elevated onefile](https://pyinstaller.org/en/stable/operating-mode.html) |
| types-pywin32 | 312.0.0.20261224 | Dev only | For `mypy --platform win32` |
| SQLite (bundled) | 3.50.4 on Windows | n/a | [Rare WAL corruption bug](https://www.sqlite.org/wal.html) with two writers. Use one writing connection |

**Frontend**

| Package | Version | React 19 / TS 6 / Vite 8 status | Trap |
|---|---|---|---|
| react, react-dom | 19.3.1 | Baseline [T] | |
| [typescript](https://www.npmjs.com/package/typescript) | 6.0.3 (`~6.0`) | Baseline [T] | `latest` is 7.1.2, which breaks compiler-API tools |
| vite / @vitejs/plugin-react | 8.4.6 / 6.4.0 | Baseline [T] | The locked 8.3.1 has a [critical RCE](https://github.com/advisories/GHSA-p4f5-76q4-ffq7). Never use `--host` |
| react-router-dom | 7.18.8 | Works [T] | The locked 7.18.4 has [high advisories](https://github.com/advisories/GHSA-2rq8-3rm6-2w8f) |
| [@tanstack/react-query](https://www.npmjs.com/package/@tanstack/react-query) | 5.108.10 | Works [T] | |
| [recharts](https://www.npmjs.com/package/recharts) (optional) | 3.11.3 | Works [T] | About 110 kB gzip; lazy-load |
| [orval](https://www.npmjs.com/package/orval) (dev) | 8.56.0 | Works on TS 6 and 7 [T] | Releases every few days. Pin exactly |
| [msw](https://www.npmjs.com/package/msw) (dev) | 3.0.13 | Works [T] | v3 renamed APIs; agents tend to write v2 code |
| [vitest](https://www.npmjs.com/package/vitest) / jsdom | 5.1.2 / 31.3.0 | Works [T] | jsdom needs Node 24.15 or later |
| @testing-library react / dom / user-event / jest-dom | 16.3.3 / 10.4.2 / 14.6.15 / 8.0.0 | Installed; the last two not exercised | |
| [@playwright/test](https://www.npmjs.com/package/@playwright/test) | 1.66.1 | Works with system Chrome [T] | Use `channel: 'chrome'` |
| oxlint | 1.99.0 | Works [T] | |

**Tools:** uv 0.14.0, Ruff 0.17.8, mypy 2.5.0, pytest 9.2.0, Schemathesis 4.36.5, pip-audit 2.10.1, Gitleaks 8.30.1. Test only: pySigma 2.5.0, rsigma 0.31.0, evtx 0.19.0. Evaluation only: pandas 3.1.2. No scanner was run against this repository.

## Four parts, each with one non-obvious constraint

### Frontend: keep React and record the deviation

The PDF recommends Flutter for a "Windows/Android interface", but the README ends v0.1 in a web dashboard and the Windows part is a headless collector. Flutter's shared-code benefit therefore does not apply yet. Flutter's own docs call its web output [unsuitable for text-rich pages](https://docs.flutter.dev/platform-integration/web/faq) such as the existing landing page, and its [web accessibility is off by default](https://docs.flutter.dev/ui/accessibility/web-accessibility). Record the choice as an architecture decision with a "deviations from proposal" table. FE has suggested wording. A later Flutter Android client can use the same OpenAPI contract.

**Run `npm update` before any feature work.** The committed lockfile has one critical and two high audit entries; the update clears them and the build still passes [T, FE]. Add `"strict": true` to `tsconfig.app.json`, because strict mode is active today only through a TypeScript 6 default.

Build five screens in this order: app shell and Login, Alerts with detail, Devices, Incidents with detail, Overview. Alert detail matters most, because it shows evidence events, the matched rule, the anomaly score and the risk breakdown together. Low severity and the accent share one colour (`#38bdf8`), so always print the severity as text.

The session design follows [RFC 10017](https://www.rfc-editor.org/rfc/rfc10017.txt), whose section 7.1 says a frontend with its own backend can rely on cookie-based sessions. [OWASP prefers opaque sessions](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html) over JWTs here, so state plainly in the project report that the JWT is used because the PDF asks for it and that the `sid` lookup supplies logout. `SameSite=Strict` is not enough alone: **a page on another localhost port still sent the cookie**, and only the server-side header check blocked it [T, FE].

### Backend: storage and detection commit separately

Ingestion validates each event separately, inserts with `ON CONFLICT DO NOTHING`, and queues detection in the same transaction. One bad event must not sink a batch: a NUL character inside JSON caused an unhandled error until it was replaced [T, BE]. The worker claims batches with a 60-second lease. After a worker was killed mid-job, all 53 jobs still produced 53 unique findings [T, BE]. The exact claim query is in BE section 6. It also returns rows it has just marked `dead`, so the worker must check `status`.

Neo4j solves no v0.1 problem. PostgreSQL answered 4-hop queries on 50,000 edges in 4.2 ms, while an idle Neo4j used 503 MB [T, BE]. This is not a fair speed contest, only proof that PostgreSQL is enough. SQL/PGQ graph queries were [removed from PostgreSQL 19](https://www.postgresql.org/message-id/E1x3f62-00000003sxF-0zQO@gemulon.postgresql.org), although many pages still claim them.

| Control | Setting |
|---|---|
| Passwords | `PasswordHash.recommended()` (122 ms here [T]); 15 to 128 characters; common-password blocklist; `threading.Semaphore(4)`; verify a dummy hash for unknown users |
| Login limits | 10/min per IP; account locked 15 min after 10 failures; the same 401 message in every case |
| Other limits | Enrolment 5/min per IP; agent events 120/min per credential; dashboard 300/min per user |
| Body size | 64 KiB default; 1 MiB on the event route, using FastAPI's [`max_body_size`](https://fastapi.tiangolo.com/advanced/request-body-limits/) |
| Audit log | Written in the same transaction as the change. `tl_app` has only `SELECT, INSERT`; triggers block changes. A superuser can still tamper |
| Pool | `pool_size=10, max_overflow=5, pool_pre_ping=True`, `expire_on_commit=False` |
| Retention | Daily delete of events over 30 days old, except those linked to an incident |

### Detection: rules decide, ML only supports

Event names follow ECS style in a small custom schema, because [ECS has 2,816 fields](https://raw.githubusercontent.com/elastic/ecs/v9.6.0/generated/csv/fields.csv). The rule prototype matched rsigma on 1,658 real sample events with no disagreements on base rules [T, DET].

ATT&CK IDs are a trap. **T1562.\* and T1070.001 are revoked** in the [current v20.2 data](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.2.json), so AI-written rules will often carry dead IDs. Use the table below.

"Score" is the rule alone on a default asset with no model [C]. At 50 or more, an alert opens an incident by itself.

| Rule | Logic | Severity / confidence | ATT&CK | Main entity (R20) | Score | Needs on a stock client |
|---|---|---|---|---|---|---|
| TL-AUTH-001 | 4625, >=10 in 5 min per device + user | medium / 0.8 | T1110.001 | `target_user.name` | 32.0 MEDIUM | Nothing |
| TL-AUTH-002 | 4625, >=5 distinct users in 10 min per device + source IP | high / 0.75 | T1110.003 | `src.ip` | 45.0 MEDIUM | Nothing |
| TL-AUTH-003 | TL-AUTH-001, then 4624 (types 2,3,7,10,11), same user, within 15 min | high / 0.85 | T1110, T1078 | `target_user.name` | **51.0 HIGH** | Nothing |
| TL-ACCT-001 | 4720 | medium / 0.7 | T1136.001 | `target_user.sid` | 28.0 MEDIUM | Nothing |
| TL-ACCT-002 | 4732 with group SID `S-1-5-32-544` | high / 0.85 | T1098.007 | `target_user.sid` | **51.0 HIGH** | Setup script |
| TL-SVC-001 | 7045 or 4697, user-writable path or script host | high / 0.8 | T1543.003 | `service.name` + path | 48.0 MEDIUM | 7045: none expected |
| TL-TASK-001 | 4698, script host or user-writable path | medium / 0.7 | T1053.005 | `task.name` | 28.0 MEDIUM | Setup script |
| TL-LOG-001 | 1102 or System 104 | high / 0.95 | T1685.005 | constant `-` | **57.0 HIGH** | Nothing for 1102 |
| TL-PROC-001 | 4688 from Temp or Public | medium / 0.5 | T1204.002 | `process.path` | 20.0 LOW | Setup script |
| TL-PS-001 | 4688, powershell/pwsh with an encoded command | high / 0.85 | T1059.001, T1027.010 | `actor.sid` | **51.0 HIGH** | Setup script + command-line policy |
| TL-DEF-001 | Defender 5001, 5010, 5012 | high / 0.9 | T1685 | `control.setting` | **54.0 HIGH** | None expected |
| TL-POL-001 | 4719 audit policy changed | high / 0.9 (confidence set here) | T1685.001 | `control.setting` | **54.0 HIGH** | [Always logged](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4719) |

Two high-severity rules land in MEDIUM on a default asset, so severity and risk level must be separate fields in the API and UI.

**Model.** The ten features are `failed_logons, failed_logon_ratio, new_src_ip, hour_sin, hour_cos, unique_processes, new_process_paths, net_connections, new_dst_ips, privileged_logons`. Use 200 trees and `contamination="auto"`, and never call `predict()`: it flagged 17% of normal windows [T, synthetic]. The model cannot see features that never varied in training, and it saturates (25 failures scored 0.537, 2,500 scored 0.541). It scored near zero recall on beaconing.

```python
raw = -model.score_samples(x)
p   = np.searchsorted(calib_sorted, raw, side="right") / (len(calib_sorted) + 1)
A   = min(1.0, max(0.0, (p - 0.90) / 0.10))     # p is a rank, not a probability of attack
```

| Model state | Condition | `ml_conf` |
|---|---|---|
| `unavailable` | No model, or a hash, version or feature mismatch | 0 |
| `provisional` | Synthetic only, or fewer than 400 real windows | 0.5 |
| `ready` | >=400 real windows, >=100 held out for calibration, >=3 days covered | 0.8 |

400 windows equal 100 host-hours. An ML-only alert needs `p >= 0.99` in 2 of the last 3 windows and at least two features outside their usual range. Because `p` divides by `n + 1`, **that gate cannot be reached with fewer than 99 calibration windows** [C]. **On synthetic data alone, an ML-only alert on a default asset peaks at 24.0, which is LOW** [C]. Without a real baseline, the demo can show ML as context but cannot show it raising a MEDIUM alert on a default device.

**Risk formula** (`risk_version = "1"`; default criticality `medium`, exposure `internal`):

```python
SEV  = dict(none=0, informational=.10, low=.25, medium=.50, high=.75, critical=.95)
CRIT = dict(low=0, medium=.5, high=.75, critical=1)
EXP  = dict(isolated=0, internal=.5, internet=1)

A   = min(1, max(0, (p - .90) / .10))
r   = SEV[sev] * rule_conf
a   = 0.60 * A * ml_conf
k   = min(.50, .25*verified + .10*inferred) if (r or a) else 0
L   = 1 - (1-r) * (1-a) * (1-k)
ctx = 0.60 + 0.25*CRIT[crit] + 0.15*EXP[exp]
score = 100 * L * ctx * (1 - min(.40, mitigation))
```

Bands: LOW below 25, MEDIUM 25 to below 50, HIGH 50 to below 75, CRITICAL 75 and above. The five worked examples in DET section 7 recompute correctly [C] and should become unit tests. The breakdown shown in the UI adds up exactly [C]:

| Part | Points |
|---|---|
| Rule | `100*r` |
| Anomaly | `100*(1-r)*a` |
| Relationships | `100*(1-r)*(1-a)*k` |
| Context | `100*L*(ctx-1)` |
| Mitigation | `-100*L*ctx*min(.40, mitigation)` |

**Promotion to an incident**, when any of these holds: risk is 50 or more; two or more alerts from different rules on one device within 60 minutes, at least one MEDIUM, with a verified relationship; or an analyst promotes it. Attach to an incident that is not closed, shares the device or a hard identifier, and was active in the last 24 hours. Incident risk is the highest member's risk.

**Evaluation.** Compare rule-only, ML-only and hybrid on the same host-windows at a similar false-positive rate (1% or less). Freeze rules and weights with a git tag before a teammate who has not seen the thresholds writes the test scenarios. At 0.1% malicious windows, 80% recall and a 1% false-positive rate give only 7.4% precision [C], so report false alerts per host per day. Full protocol and safe wording: DET section 8.

### Agent: replay is the main path, Windows is the thin edge

The pipeline is collector, pure XML normaliser, SQLite outbox, sender. Only the collector and DPAPI storage need Windows. In fault tests, 2,000 events arrived exactly once in storage despite lost responses, and ten kill tests left rows and bookmark consistent [T, AG, Linux].

- **Write events and bookmark in one SQLite transaction.** Start at future events on first run. Use strict bookmarks to detect a cleared log.
- Stock Windows clients [do not list defaults](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations) for auditing 4688, 4697, 4698 and 4732. A reversible `auditpol` script using GUIDs enables them (AG section 2). The agent reports missing policy and never changes it.
- Command lines are off by default. Redaction missed real secrets in testing, for example `mysql -phunter2` [T, AG].
- Store the credential with machine-scope DPAPI plus an ACL for SYSTEM and Administrators. The ACL is the real control.
- Offer no `--insecure` flag and no remote commands. The agent has no inbound port.

**Best answer to "no Windows machine":** GitHub's hosted [Windows runners run as administrator](https://docs.github.com/en/actions/reference/runners/github-hosted-runners). A CI job can cause real 4625, 4698, 4720 and 7045 events and save the XML as fixtures. That runner is Windows Server 2025, so one final check on a Windows 11 VM is still needed.

## The reconciled contract: 45 conflicts and gaps, one answer each

Everything in this section is **this report's reconciliation**. Some rows fill gaps that only appear when the notes are read together. The notes already agree on `/api/v1/agent/events`, `/api/v1/agent/enrol`, the `tle_` and `tld_` formats, the cookie name, the CSRF header, the 8-hour session, incident state names, risk bands, enrolment limits and "device comes from the credential".

### Events and ingestion

| # | Topic | Notes say | Chosen | Reason |
|---|---|---|---|---|
| R1 | Event shape | DET: typed objects with `category`/`action`/`outcome`. AG: `event_type` + free `data`. BE: `event_type`, `event_code` columns | DET's typed shape. No `event_type`, no `data` | Rules use these paths; DET's model validated 1,658 real events |
| R2 | Time fields | DET: `time`, `observed_at`. AG, BE: `occurred_at`; AG: `sent_at` per batch | `occurred_at` per event, `sent_at` per batch, `received_at` by server. No `observed_at` | Two of three notes agree; `sent_at` covers skew and queue delay |
| R3 | `schema_version` | DET: `"1.0"` per event. AG: `1` per batch. BE: smallint | String `"1.0"` on the batch, stored per event as text | One check before event validation. The outbox stores the version and never mixes versions in a batch |
| R4 | Device in body | DET: `device{id, hostname}`. AG, BE: never | Not in the body; an unknown field is rejected. The worker adds `device.*` before rules run | Prevents spoofing; rules still group by `device.id` |
| R5 | Platform | DET: `platform` in the event. AG: `devices.platform = simulator` | Not in the event. `devices.platform='windows'` and `devices.kind IN ('endpoint','simulator')`, set by the administrator on the enrolment token | A simulated host must still match `product: windows` rules |
| R6 | Synthetic marker | DET: `collector: synthetic`. AG: `synthetic` flag | Event flag `synthetic`. It must equal `kind == 'simulator'`, else reject with `synthetic_mismatch`. `source.collector` is `eventlog`, `poll` or `agent` | Works both ways and leaks no label through the collector name |
| R7 | Event code | DET: `source.code` string. AG, BE: `event_code` integer | `source.code`, string | Other platforms will not use integers |
| R8 | Raw data | DET: optional `raw`. AG: never raw XML. BE: `raw jsonb` | No raw data on the wire. Column `payload jsonb` holds the validated event | Data minimisation |
| R9 | Event key | DET: `event_id` primary key. BE, AG: composite | `UNIQUE (device_id, event_id)` | Otherwise one device can suppress another's events |
| R10 | Event ID | DET hashes polled events; AG uses UUIDv7 | Log events: UUIDv5 over `device_id\|channel\|record_id\|SystemTime\|code`, using the raw `SystemTime` text and one fixed namespace. Polled and agent events: `uuid7()`, saved in the outbox before sending. Replay: UUIDv5 over `device_id\|run_id\|line` | Retries reuse the stored ID |
| R11 | Compression | AG: gzip. BE: none | No gzip. Any `Content-Encoding` returns 415 | 500 events at DET's p95 size (751 bytes) are about 376 KB, well under 1 MiB. A gzip body sent to plain FastAPI returned 400 [C] |
| R12 | Batch limits | AG: agent 500, server 1,000. BE: 500 | Agent: 500 events, 1,000,000 bytes or 5 s. Server: 500 events (422 above), 1 MiB body (413) | One number, with a small size margin |
| R13 | Per-event limit | BE: 64 KiB. AG: 413, halve the batch | Over 64 KiB: that event is rejected with `event_too_large`. 413 applies to the whole body only | One bad event never blocks a batch |
| R14 | Success code | BE prototype: 202. AG: 200 | 200 | The agent deletes local data on this answer |
| R15 | Rejection format | AG: `event_id` + `code`. BE: index + reason | `{index, event_id or null, code}` | A malformed event may have no usable ID |
| R16 | Encoded PowerShell | DET matches `command_line`. AG drops it by default | Add `process.encoded_command` (`true`, `false`, or `null` if unavailable). The agent computes it in memory, then discards the text. TL-PS-001 matches this field | **Otherwise TL-PS-001 never fires in the default mode.** State it in the consent notice |
| R17 | Unknown usernames | AG: keyed hash for sub-status 0xC0000064. DET: plain name | `target_user.name = "hash:<hex>"`, keyed by a per-device secret | Counting distinct users still works |
| R18 | Task and service text | AG keeps logon type and run level. DET: name, command | `task.name` and `task.command` (executable path only). `service.path` is redacted | No rule uses the rest |
| R19 | Events collected | DET maps 4634, 4647, 4672, 4702, 4719, 4726 and firewall events. AG's query lacks them | Security: 4624, 4625, **4672**, 4688, 4697, 4698, **4719**, 4720, 4732, 1102. System: 7045, 104. Defender: 1116, 5001, 5007, 5010, 5012 | `privileged_logons` needs 4672 and TL-POL-001 needs 4719. Drop 4624 type 5, and 4672 for SYSTEM. Map the 4672 subject to `target_user` |

### Detection, risk and lifecycle

| # | Topic | Notes say | Chosen | Reason |
|---|---|---|---|---|
| R20 | Deduplication | BE: unique `findings.dedup_key`. DET: `(rule_id, device_id, main entity)` | Two keys. `findings.dedup_key = rule_id:device_id:entity:trigger_event_id`. `alerts.group_key = rule_id:device_id:entity`, unique while the alert is not closed | The first makes worker retries safe; the second groups repeats. `event_count` is counted from linked events, never incremented |
| R21 | Suppression | DET: 60 min | After closing, hits on the same key within 60 min are counted but open no alert, unless the risk band is higher | Clarifies DET |
| R22 | Firewall rule | DET: TL-FW-001. AG: exclude until IDs are confirmed | TL-FW-001 moves to v0.2. TL-POL-001 replaces it, so the count stays 12 | The IDs come from community sources |
| R23 | Late events and restart | DET: 10 min lateness; rebuild state from the last 15 min. AG: replay sends 7-day-old events | Measure lateness against a per-device watermark (latest `occurred_at`, capped at `received_at` + 5 min), not the clock. Later arrivals are stored but not correlated. After a restart, rebuild from the last **30 min** of event time | A wall-clock test would discard most of a replayed baseline. TL-AUTH-003 can span 5 + 15 = 20 min, so 15 min loses state |
| R24 | ML timing | DET: ML joins the rule alert's risk, but windows close up to 15 min later | Create the alert at once with `ml_status: pending`. When its window closes, rescore, append a `risk_scores` row and recheck promotion | Rule alerts must not wait for ML |
| R25 | `net_connections` | AG sends only new tuples. DET counts connections | The agent sends each `(process, remote IP, port, protocol)` once per clock-aligned 15 min. The feature is distinct tuples per window | Otherwise it falls to zero on a stable host |
| R26 | Local hour | DET needs a time zone; no note stores one | The heartbeat sends `utc_offset_minutes`, stored on the device | Needed by `hour_sin` and `hour_cos` |
| R27 | Synthetic data and models | AG: detection must not read the flag. DET: `ready` needs real windows | Detectors never read it. Training code reads it only to set the model state | Both rules hold |
| R28 | Severity and level | DET, BE: lowercase severity, uppercase level. FE's sample UI has one lowercase severity | `severity`: `informational, low, medium, high, critical`. `risk_level`: `LOW, MEDIUM, HIGH, CRITICAL`. `risk_score`: one decimal, rounded before banding | They measure different things |
| R29 | Asset context | BE: `criticality` 1 to 5. DET: four names | Text: `low, medium, high, critical`. Exposure: `isolated, internal, internet` | The formula uses the names |
| R30 | Mitigations | DET: only system-verified controls; no note stores them | `devices.confirmed_controls`: `lockout_policy` (0.15), `mfa` (0.15). An analyst confirms them, audited, and they apply to TL-AUTH rules only. The Defender-blocked value (0.30) is deferred | Keeps all seven PDF inputs working without claiming automatic checks |
| R31 | Relationships | BE: `entities` and `edges` tables. DET: relationship rows. AG: no unused tables | One `alert_relationships` table: `from_alert_id, to_alert_id, type (verified\|inferred), basis, evidence_event_ids, created_by_rule`. No `graph/` module | The graph screen is deferred |
| R32 | Risk records | BE: `formula_version`, no alert subject. DET: `risk_version` per alert | `risk_version`. Subjects: `alert`, `device`, `incident`. Device risk is its highest open alert, else 0 | Device risk was undefined in all notes |
| R33 | Offline and gap alerts | AG: a missing heartbeat raises a low alert. DET: no such rule | Offline badge after 180 s and gap shown in device health. No alert | Laptops sleep, and simulators always go offline |
| R34 | Alert feedback | BE: `open, acknowledged, closed`. DET: analyst verdicts | Keep the three states. Closing requires `verdict`: `true_positive, false_positive, benign_expected` | Verdicts feed evaluation |
| R35 | Allowlist, training | DET: allowlist entries and a retrain button. FE: no Settings screen | Allowlist is a reviewed YAML file: rule ID, conditions, reason, author, expiry of 90 days or less. Training is `python -m app.cli train-model` | No screen needed; git records changes |

### Product, repository and tests

| # | Topic | Notes say | Chosen | Reason |
|---|---|---|---|---|
| R36 | Roles | AG: viewer, analyst, admin. BE, PDF: administrator, analyst, user | `administrator, analyst, user` | Matches the PDF |
| R37 | Accounts | BE: administrators create users. FE: no Settings; remove `/signup` | `python -m app.cli create-user` and `set-role`, both audited. No `/users` API. Incidents support "assign to me" only | Smaller attack surface |
| R38 | CORS | AG: list exact origins. FE: no CORS middleware | None. A test asserts no CORS headers | Same origin everywhere |
| R39 | HTML lint rule | AG: ESLint. The repository uses oxlint | oxlint `react/no-danger: "error"` | Confirmed working in 1.99.0 [C] |
| R40 | Shared event model | DET: one shared Python file. FE: no runtime code in `shared/`. BE: separate projects | Source: `backend/app/contracts/events.py`. Agent tests must produce `shared/examples/events/*.json`; backend tests must accept the same files | No cross-project import; drift fails CI |
| R41 | API schema location | FE: `backend/app/schemas/`. BE: per module | Per module | The export reads `app.openapi()` either way |
| R42 | Development CA | AG: mkcert. BE: Caddy or mkcert | Caddy's CA for the demo, its root passed through `--ca-file`. Plain HTTP on loopback only with an explicit development setting | One CA |
| R43 | Credentials | AG: rotation in v0.1. BE: silent. The secret can contain `_` | Rotation is a stretch goal; revoke and re-enrol cover the need. Parse with `split("_", 2)` | About half of `token_urlsafe(32)` secrets contain `_` [C] |
| R44 | Live test counts | AG: 6 wrong passwords. DET: threshold 10 | Repeat at least 10 times | Six will not fire TL-AUTH-001. See the lockout risk below |
| R45 | Work split | BE: three agents, with pipeline and Windows agent together. AG: four parts | Four areas, listed below | BE's split overloads one owner |

One smaller slip: DET's worked example 2 uses confidence 0.9 for "success after failures", while its rule table says 0.85. Use 0.85 in the rule file. The example would then score 84.1 instead of 85.1 [C].

### Event model to commit

This amended model was run on Pydantic 2.14.4 [C]. It accepted a sample 4625 event and rejected `device_id`, `risk_score`, a naive timestamp, an unknown category and a missing required object. It has not been rerun on the EVTX samples.

```python
# backend/app/contracts/events.py
from enum import StrEnum
from typing import Annotated, Literal, Self
from uuid import UUID
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, IPvAnyAddress, model_validator

S = Annotated[str, Field(max_length=1024)]
class M(BaseModel): model_config = ConfigDict(extra="forbid")

class Category(StrEnum):
    AUTHENTICATION = "authentication"; ACCOUNT = "account"; PROCESS = "process"
    SERVICE = "service"; SCHEDULED_TASK = "scheduled_task"; NETWORK = "network"
    SECURITY_CONTROL = "security_control"; AUDIT_LOG = "audit_log"; AGENT = "agent"

class Source(M):
    collector: Literal["eventlog", "poll", "agent"]
    channel: S | None = None; provider: S | None = None
    code: S | None = None; record_id: int | None = None
class User(M):
    name: S | None = None; domain: S | None = None; sid: S | None = None; logon_id: S | None = None
class Auth(M):
    logon_type: int | None = None; status: S | None = None; sub_status: S | None = None
class Parent(M):
    pid: int | None = None; name: S | None = None; path: S | None = None
class Process(M):
    pid: int | None = None; name: S | None = None; path: S | None = None
    command_line: S | None = None            # "redacted" mode only
    encoded_command: bool | None = None      # None = command line not available
    started_at: AwareDatetime | None = None; parent: Parent | None = None
class Group(M):
    name: S | None = None; sid: S | None = None
class Service(M):
    name: S | None = None; path: S | None = None; start_type: S | None = None; account: S | None = None
class Task(M):
    name: S | None = None; command: S | None = None      # executable path, no arguments
class Endpoint(M):
    ip: IPvAnyAddress | None = None; port: int | None = Field(None, ge=0, le=65535)
class Network(M):
    protocol: S | None = None; direction: S | None = None; state: S | None = None
class Control(M):
    product: S | None = None; setting: S | None = None
    old_value: S | None = None; new_value: S | None = None; threat_name: S | None = None

REQUIRED = {"authentication": "target_user", "process": "process", "service": "service",
            "scheduled_task": "task", "network": "dst", "security_control": "control"}

class Event(M):
    event_id: UUID
    occurred_at: AwareDatetime
    category: Category
    action: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    outcome: Literal["success", "failure", "unknown"] = "unknown"
    synthetic: bool = False
    source: Source
    actor: User | None = None                # who did it
    target_user: User | None = None          # who logged on, or who it was done to
    auth: Auth | None = None; process: Process | None = None; group: Group | None = None
    service: Service | None = None; task: Task | None = None
    src: Endpoint | None = None; dst: Endpoint | None = None
    network: Network | None = None; control: Control | None = None

    @model_validator(mode="after")
    def _object_for_category(self) -> Self:
        need = REQUIRED.get(self.category)
        if need and getattr(self, need) is None:
            raise ValueError(f"category {self.category} requires {need}")
        return self
```

Actions: `logon`, `privileged_logon`, `process_started`, `user_created`, `group_member_added`, `service_installed`, `task_created`, `log_cleared`, `audit_policy_changed`, `protection_disabled`, `config_changed`, `malware_detected`, `connection_observed`, `collection_gap`. Field mapping per event ID is in DET section 1. Remember that 4688's `ProcessId` is the parent, 1102 stores its data under `UserData`, and `IpAddress` of `-` becomes null. 7045 and 4697 can describe the same install, so count one per device, service name and path within 60 s.

### Agent endpoints

```json
POST /api/v1/agent/events        Authorization: Bearer tld_<credential_id>_<secret>
{"schema_version": "1.0", "batch_id": "<uuid>", "sent_at": "2026-12-26T10:00:00Z", "events": [ ... ]}

200 {"accepted": ["<uuid>"], "duplicates": ["<uuid>"],
     "rejected": [{"index": 3, "event_id": null, "code": "invalid_event"}]}
```

Rejection codes: `invalid_event`, `event_too_large`, `synthetic_mismatch`.

| Response | Agent action |
|---|---|
| 200 | Delete accepted, duplicate and rejected rows; count the rejected ones |
| 413 | Halve the batch and retry |
| 429, 502, 503, 504, network error | Keep the queue; wait `Retry-After` plus jitter, else a random 0 to min(300 s, 2 s x 2^n) |
| 401, 403 | Stop, keep the queue, show "revoked", retry every 15 min |
| 400, 415, 422 | Quarantine the batch, log its ID, continue |
| TLS failure | Keep the queue; never downgrade |

**Enrolment**
1. The administrator calls `POST /api/v1/devices/enrolment-tokens` with `{kind}` and sees `tle_<43 chars>` once. It expires in 15 minutes.
2. `threatlens-agent enrol --server https://host --ca-file ca.pem` prints the notice, requires `I AGREE`, and reads the token from a hidden prompt, never an argument.
3. `POST /api/v1/agent/enrol` sends `{token, hostname, os_version, agent_version, consent_version}` and returns `{device_id, kind, credential}` once. Every failure is the same 401.
4. The server consumes the token with one atomic `UPDATE ... WHERE used_at IS NULL AND expires_at > now() RETURNING id`, creates the device and credential, and writes the audit row in the same transaction.
5. Each request looks up `credential_id`, compares SHA-256 with `hmac.compare_digest`, and checks `revoked_at`.

**Heartbeat:** `POST /api/v1/agent/heartbeat` every 60 s, returns 204. Fields: `agent_version, sent_at, utc_offset_minutes, queue_depth, oldest_queued_seconds, dropped_count, rejected_count, command_line_mode (none|redacted), collectors: [{name, health}]`. Health is `ok, access_denied, audit_disabled, gap` or `error`. The backend uses it to show each rule as `active` or `blind`.

### Dashboard endpoints

All are under `/api/v1`. Lists return `{items, next_cursor}` with a default of 50 and a maximum of 100. Errors return `{detail, code, request_id, errors}`.

| Endpoint | Permission | Notes |
|---|---|---|
| `POST /auth/login` | Public | `{email, password}`; sets the cookie; returns the user, never the token |
| `GET /auth/me`, `POST /auth/logout` | Signed in | Logout sets `revoked_at` |
| `GET /health` | Public | No detail |
| `GET /overview` | Signed in | Counts by `risk_level`, devices online, recent alerts |
| `GET /devices`, `GET /devices/{id}` | Signed in | `user` sees owned devices only; others give 404 |
| `PATCH /devices/{id}` | Administrator, analyst | Criticality, exposure, confirmed controls. Owner: administrator only |
| `POST /devices/enrolment-tokens`, `POST /devices/{id}/revoke` | Administrator | Audited |
| `GET /events` | Administrator, analyst | Filter by device, category, time |
| `GET /alerts`, `GET /alerts/{id}` | Signed in | Detail includes evidence, rule, ML explanation, relationships and breakdown. `user` gets no raw events |
| `PATCH /alerts/{id}` | Administrator, analyst | `{status, verdict, note}` |
| `GET /incidents`, `GET /incidents/{id}` | Signed in | |
| `POST /incidents` | Administrator, analyst | Manual promotion from `alert_ids` |
| `PATCH /incidents/{id}` | Administrator, analyst | `{state, version, note, assign_to_me}`. 409 for a stale version or illegal transition |
| `POST /incidents/{id}/notes` | Administrator, analyst | |
| `GET /detection/status` | Signed in | Model state; rules active or blind |
| `GET /audit-log` | Administrator | API only, no screen |

**Session:** `Set-Cookie: __Host-Http-tl_session=<JWT>; Path=/; Max-Age=28800; Secure; HttpOnly; SameSite=Strict`. Claims are `iss=threatlens`, `aud=threatlens-web`, `sub`, `sid`, `iat`, `exp`. Read the role from the database. Every unsafe method, login included, needs `X-ThreatLens-CSRF: 1`, an allowed `Origin`, and `Sec-Fetch-Site: same-origin` when that header is present. Do not compare `Origin` with `Host`. User routes ignore bearer headers; agent routes ignore cookies.

**Incident transitions:** `new` to `investigating` or `false_positive`; `investigating` to `contained`, `resolved` or `false_positive`; `contained` to `investigating` or `resolved`; `resolved` and `false_positive` to `investigating`, with a reason.

### Database changes to the BE sketch

Start from BE section 7 and apply these changes.

| Table | Change |
|---|---|
| `devices` | Text `criticality` and `exposure`. Add `platform`, `kind`, `confirmed_controls`, `utc_offset_minutes`, `agent_health jsonb`, `consent_version`, `consented_at` |
| `enrolment_tokens` | Add `kind` |
| `ingest_batches` | Add `sent_at`, `schema_version`. Flag skew above 5 min between `sent_at` and `received_at` |
| `events` | Replace `event_type`, `event_code`, `raw` with `category`, `action`, `outcome`, `source_channel`, `source_code`, `payload`. Split `user_name` into `actor_name` and `target_user_name`. Index `(category, action, occurred_at DESC)` |
| `findings` | `source IN ('rule','ml')`; `dedup_key` per R20 |
| `alerts` | Add `group_key` (partial unique index where `status <> 'closed'`), `severity`, `risk_score numeric(4,1)`, `risk_level`, `ml_status`, `verdict`, `suppressed_count` |
| `risk_scores` | `subject_type IN ('alert','device','incident')`; `risk_version` |
| New | `alert_relationships`, `ml_windows` (features, raw score, `p`, model version) |
| Dropped | `entities`, `edges` |

Evaluation labels stay in files outside the application database.

## Build order: one foundation commit, then four areas that barely overlap

### Freeze these first

One owner builds the foundation alone. Parallel work starts when its checks pass.

| Order | Freeze | Check |
|---|---|---|
| 0 | `.gitignore` (**currently empty**): `.env`, `secrets/`, `*.pem`, `*.key`, model files. Install uv. Get PostgreSQL 18.7 running. `npm update` | A database connection works; the frontend builds |
| 1 | `backend/app/contracts/events.py`, enums, and at least 10 files in `shared/examples/events/` | Examples validate |
| 2 | All SQLAlchemy models and one Alembic migration, including `tl_owner`, `tl_app` and audit triggers | Upgrade and downgrade pass; `alembic heads` prints one |
| 3 | Every router with real request and response models, returning 501; `core/permissions.py`; the error shape | Route test: each route has a permission or is on the public list (login, health, agent enrol) |
| 4 | `shared/openapi.json` and generated frontend code | Regenerating leaves no diff |
| 5 | Internal function signatures below; CI skeleton | Imports and type checks pass |

```python
# Called by the worker. Each runs inside the caller's transaction and never commits.
def enrich(db, batch_id: int) -> list[EnrichedEvent]: ...                      # events
def evaluate_rules(events: list[EnrichedEvent], state) -> list[FindingDraft]: ...  # detection, pure
def compute_risk(x: RiskInput) -> RiskResult: ...                              # risk, pure
def record_finding(db, draft: FindingDraft) -> Finding: ...                    # detection
def raise_or_update_alert(db, finding: Finding, risk: RiskResult) -> Alert: ...   # alerts
def promote_if_needed(db, alert: Alert) -> Incident | None: ...                # incidents
def write_audit(db, actor, action, target, outcome, detail) -> None: ...       # core
```

### Natural ownership areas

There are four areas for three agents. The planner decides how to combine them.

| Area | Owns | Depends on | Works without |
|---|---|---|---|
| **Platform and product API** | `backend/app/core/`, `modules/{auth,devices,alerts,incidents,dashboard}/`, `cli.py`, `backend/alembic/`, `infrastructure/` | Foundation | Real detections (seed rows) |
| **Detection pipeline** | `modules/{ingest,events,detection,risk}/`, `worker.py`, rule YAML in `modules/detection/rules/`, evaluation in `ml/` | Event model, function signatures | Agent (use example files), frontend |
| **Endpoint and simulator** | `agents/windows/` (`threatlens_agent/`, `threatlens_sim/`), `sample-data/`, Windows CI job | Event model, three agent endpoints | Backend logic (use a stub server) |
| **Frontend** | `frontend/` | `openapi.json` | Backend (`VITE_API_MOCK=1 npm run dev`) |

- **Cheapest seams:** endpoint work touches the rest only through JSON files and three endpoints. Frontend work touches it only through `openapi.json`.
- **Densest seam:** pipeline to alerts and incidents. Keep it to the function signatures above.
- **Uneven risk:** the pipeline has the most logic. The Windows edge has the most unknowns, so its CI job should start early.

| Shared file | Rule |
|---|---|
| `backend/alembic/versions/` | Platform owner only; others request changes |
| `backend/app/main.py`, `core/permissions.py` | Completed in the foundation, then closed |
| `backend/uv.lock`, `frontend/package-lock.json` | One owner each; regenerate on conflict |
| `shared/openapi.json`, `frontend/src/api/generated/` | Generated only. A contract change is its own small commit |
| `frontend/src/App.tsx` | Split once into `MarketingLayout` and `AppShell`, then closed |
| `tests/` (root) | Cross-system tests only; unit tests live beside each project |

Use one worktree, branch and database name per agent. In the agent package, name the credential module `credential_store.py` instead of `secrets.py`, to avoid confusion with Python's `secrets`.

**Integration order:** login and roles; enrolment; ingestion; worker with one rule end to end; risk and alerts; incidents; remaining rules; ML windows; security tests; demo.

```
(cd backend && uv run python scripts/export_openapi.py > ../shared/openapi.json)
(cd frontend && npm run api:gen)                     # "api:gen": "orval"
git status --porcelain shared/openapi.json frontend/src/api/generated     # must print nothing
uv run fastapi dev            # API, from backend/
uv run python -m app.worker   # worker, from backend/; run exactly one
```

### v0.1 stops at one event path

| Item | v0.1 | Later | Seam left |
|---|---|---|---|
| ZAP | Baseline scan of ThreatLens itself | Scanning user targets | Agent and user routes stay separate |
| Trivy | Optional CI use | Repository findings | `findings.source` extended by migration. Pin by digest: [a release was compromised in March 2026](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23) |
| Prowler | No | Cloud checks in a separate environment ([needs Python below 3.14](https://pypi.org/pypi/prowler/json)) | Same as Trivy |
| Android | No | Needs a [device-owner app](https://developer.android.com/reference/android/app/admin/SecurityLog) for useful logs | `devices.platform`; neutral envelope |
| ESP32 | No | Demonstration | A batch of one event over HTTPS is valid |
| Neo4j, attack paths | No | When the thresholds in the decision table are met | Typed host, user, IP and process fields |
| LLM | Template text from `explain(alert) -> str` | Opt-in explanations | Structured `evidence` JSON |
| Agent extras | Elevated console | Windows service, Sysmon, firewall events, rotation, signing | Collector interface |

Do not create stubs or empty tables for deferred items. Mark scans and attack paths as "planned" on the landing page. The Windows Agent download is listed as `available` with an empty URL; publish it only when a CI build and hash exist.

## Proof: what is tested, what is not, and when v0.1 is done

| Status | Items |
|---|---|
| **Tested on Linux** | Backend package install; Python 3.14 annotation cases; JWT rejection cases; ingestion, duplicates and NUL handling on real PostgreSQL 18.7; worker crash recovery; audit-table protection; role checks; a 1 M-event load; cookie and CSRF behaviour in Chrome 159; orval, MSW and Playwright on a three-endpoint sample; rule prototype against rsigma; risk formula over 46,656 combinations; agent outbox, retries, TLS rejection and replay determinism |
| **Tested on synthetic data only** | Every Isolation Forest result, including the 400-window gate and feature choice; both logon correlation rules |
| **Tested with fakes only** | The Windows event collector |
| **Checked for this report** | All restated arithmetic; the amended event model; the oxlint rule; the gzip response; current Docker denial |
| **Read, not tested** | Windows audit defaults, event fields, Defender IDs, DPAPI, PyInstaller limits, GitHub runner behaviour, `msw/vite`, Caddy |
| **Unverified** | **Anything on Windows. Anything in Docker**, including Compose, the Dockerfile and testcontainers. The full database schema. Rules TL-AUTH-002, TL-DEF-001 and TL-POL-001. Watermark, rescoring and suppression logic. Real false-positive rates. Browsers other than Chrome. All security scanners. Every reconciliation in this report as a working system |

### Security checks

| Gate | Checks |
|---|---|
| Every pull request | Route matrix: every route x {anonymous, user, analyst, administrator, device credential, revoked device}, failing if a route is missing; Schemathesis; Ruff `S`; pip-audit; `npm audit --audit-level=high`; Gitleaks; contract drift |
| Abuse tests | Another user's device returns 404; body `device_id` is rejected; replayed batch adds no alerts; two parallel uses of one enrolment token give exactly one success; revoked credential gets 401 on the next call; 501 events give 422; oversized body 413; gzip 415; flood 429 |
| Stored XSS | A service named `<img src=x onerror=alert(1)>` shows as plain text; Playwright sees no dialog |
| Before the demo | ZAP baseline on the local stack; manual revocation test |

Pin GitHub Actions to commit hashes. Say "tested against N selected ASVS 5.0.0 requirements", never "ASVS compliant". The ID mapping is in AG section 9.

### Acceptance criteria

Expected scores assume a default asset and no model [C]. Run each scenario on its own newly enrolled simulator device, because earlier alerts on the same device add relationship points.

| # | v0.1 is done when |
|---|---|
| 1 | `brute_force_success` gives TL-AUTH-001 (32.0, then 44.0 once linked) and TL-AUTH-003 (51.0, then 58.2), in **one HIGH incident at 58.2** |
| 2 | `persistence` gives four alerts in **one HIGH incident at 65.5**. The generator must use one `logon_id` for 4720, 4732 and 4698 |
| 3 | `log_clearing` gives exactly one alert at 57.0 and one incident |
| 4 | `noisy_benign` and `baseline` raise no HIGH alert |
| 5 | Every scenario survives a backend restart with no lost events, and resending creates no new alerts |
| 6 | With no model, the UI says "ML: not trained" and everything else works. With a model, alerts are rescored after the window closes |
| 7 | Each alert shows evidence, severity, risk level, ML status and a breakdown that adds up to the score |
| 8 | An analyst can move an incident through its states; illegal moves and stale versions give 409; the audit log records it |
| 9 | All pull-request gates pass, and after logout the old cookie gives 401 |
| 10 | The Windows CI job captures real 4625, 4698, 4720 and 7045 events, and one run on Windows 11 is recorded. If not, the report states that Windows collection is unproven |
| 11 | A secret planted in a command line never reaches SQLite or the server |
| 12 | The three-way evaluation is reported per dataset, with intervals and the synthetic-data limit |

### Main risks

| Risk | Response |
|---|---|
| The Windows collector fails on first contact | Get the Windows CI job green early; `wevtutil` fallback; replay for the demo |
| Contract drift between agents | Golden files, generated client, CI drift check, one contract owner |
| No real baseline, so ML stays `provisional` | Start collecting with consent as soon as the agent runs; present ML as supporting context |
| Windows account lockout spoils the live demo | Microsoft documents [10 failures and a 10-minute lockout](https://learn.microsoft.com/en-us/windows/security/identity-protection/account-lockout-policy) on new Windows 11 devices (seen in a search summary; another Microsoft page lists a different default). That can delay the success event, which must arrive within 15 min. Check the VM's policy first |
| Dashboard login fails over a LAN IP | The Secure cookie is dropped on plain HTTP. Use `localhost` or Caddy HTTPS |
| Worker is down or a batch goes `dead` | Show queue age and dead batches in `/detection/status` |
| Over-claiming | Use DET section 8's wording; badge synthetic data |

## Open decisions for the user

These need an answer. The planner can proceed on the stated assumptions.

| # | Question | Why it matters | Assumption until answered |
|---|---|---|---|
| 1 | **How will PostgreSQL run on this machine?** Options: join the `docker` group (effectively root access), rootless Docker, a native PostgreSQL 18 install, or no-root binaries (below) | Docker Compose, the Dockerfile and Caddy cannot be tested until Docker works | Develop on the no-root binaries; settle Docker before the infrastructure work |
| 2 | May GitHub Actions run Windows jobs, and is the repository public? | [Standard runners are free for public repositories](https://docs.github.com/en/actions/reference/runners/github-hosted-runners); it is the main planned Windows test | Yes |
| 3 | Who can provide a Windows 11 Pro or Enterprise machine or VM? This laptop has 14 GB RAM | Needed for criterion 10 and the real baseline | A VM late in the project |
| 4 | Does the supervisor accept React instead of Flutter, and no Neo4j or scanners in v0.1? | Marks may depend on the PDF | Yes, recorded as deviations |
| 5 | What should the `user` role see? The PDF does not say | Shapes queries and tests | Own devices only, read-only |
| 6 | Whose machines may supply a baseline, with written consent? | ML needs 100 host-hours to reach `ready` | None; ML stays `provisional` |
| 7 | Will the demo run on one Linux machine, or across a network? | Decides whether HTTPS setup is essential | One machine, replay plus a recorded Windows run |

**No-root PostgreSQL.** The BE tests ran PostgreSQL 18.7 on this machine as an ordinary user, with no Docker and no `sudo` [T]. The binaries are a third-party community build (Zonky embedded-postgres, on Maven Central), so use them for development only. Check the SHA-1 published beside the file, unpack outside the repository, then:

```
# https://repo1.maven.org/maven2/io/zonky/test/postgres/embedded-postgres-binaries-linux-amd64/18.7.0/
# unzip the .jar, then: tar -xJf <the .txz inside> -C "$PG"
"$PG/bin/initdb" -D "$PGDATA" -U postgres -A trust -E UTF8
"$PG/bin/pg_ctl" -D "$PGDATA" -o "-p 55418 -c unix_socket_directories='' -c listen_addresses=127.0.0.1" -l "$PGDATA.log" -w start
```

`-A trust` means no password, which is acceptable only for a throwaway database on loopback. Each parallel agent should use its own database name.

**Settled by default; object only if you disagree:** remove `/signup` and its links in the hero, navbar, footer and call-to-action; make the first administrator from the command line; keep command lines off; keep GPL-3.0 EVTX samples out of the repository; ship the agent unsigned; leave credential rotation as a stretch goal.

## Conclusion

The notes were each sound alone; the faults sat between them. The encoded-PowerShell rule needed a field the agent throws away, the privileged-logon feature needed an event the agent never collects, and a replayed baseline would have been discarded as late. A split by component would have found these only at integration. The foundation commit is therefore the most valuable work in the plan, and it deserves one owner and a hard gate.

The project's strongest claim is also narrower than its title suggests. v0.1 can show a complete, explainable and well-tested path from event to incident. It cannot yet show that the machine-learning part improves detection on real machines. Collecting a consented baseline early is the only step that changes that.
