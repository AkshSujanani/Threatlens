# Backend, Database and Security Foundation for ThreatLens v0.1

Checked 2026-12-26. Evidence labels:
- **[TESTED]** = run by this researcher on the dev machine (Linux, Python 3.14.8) in a scratch venv, with real PostgreSQL 18.7 and 19.0 binaries run as an ordinary user.
- **[READ]** or a plain link = taken from the linked source.
- **[Inference]** = design judgement.

**Not tested:** anything in Docker. The current user gets "permission denied" on `/var/run/docker.sock`, so the Compose file and Dockerfile below are unrun sketches. Fix this first (see Docker section).

**Decisions at a glance**

| Topic | Decision |
|---|---|
| Python | 3.14 (pin `>=3.14,<3.15`) |
| Web | FastAPI 0.168.5, Uvicorn 0.58.0, exact pins through `uv.lock` |
| Database | PostgreSQL **18.7** (`postgres:18.7-trixie`), not 19.0 yet |
| DB access | **Sync** SQLAlchemy 2.1.10 + psycopg 3.3.11, plain `def` endpoints, Alembic 1.20.1 |
| Passwords | `pwdlib[argon2]` 0.4.2, Argon2id |
| JWT | PyJWT 2.15.1, HS256, checked against a session row. **Not python-jose** |
| Background work | One separate worker process; `ingest_batches` table doubles as the queue (`FOR UPDATE SKIP LOCKED` + lease). No Redis |
| Graph | PostgreSQL edge table + recursive CTE. **No Neo4j in v0.1** |
| Rate limits | `limits` 5.8.0 in memory for one API process, plus account lockout stored in PostgreSQL |
| TLS | Caddy 2.11.9 in front, internal CA |

## 1. Is Python 3.14 the right choice?

### Takeaway
Yes, use 3.14. The whole stack installed from binary wheels and passed a smoke test on 3.14. Pinning 3.13 would be a step back, because 3.13 left bug-fix support in October 2026.

### Cited Findings
- 3.14: latest 3.14.11, bug fixes until 2027-10, security fixes until 2030-10. 3.13: bug-fix support ended 2026-10-01. 3.15 was released 2026-10-09 (latest 3.15.3). — [endoflife.date](https://endoflife.date/api/python.json)
- **[TESTED]** `pip install --only-binary=:all:` of about 27 direct packages succeeded on 3.14.8, and `pip check` found no conflicts.

| Package | Version (date) | 3.14 classifier | 3.14 binary status | Note |
|---|---|---|---|---|
| [fastapi](https://pypi.org/pypi/fastapi/json) | 0.168.5 (2026-12-25) | Yes | pure Python | needs >=3.11 |
| [starlette](https://pypi.org/pypi/starlette/json) | 1.11.2 (2026-12-19) | Yes | pure Python | now past 1.0 |
| [uvicorn](https://pypi.org/pypi/uvicorn/json) | 0.58.0 (2026-12-16) | Yes | pure Python | |
| [uvloop](https://pypi.org/pypi/uvloop/json) | 0.24.0 (2026-12-08) | **No** (stops at 3.13) | cp314 wheels | [CI tests 3.14 and 3.15](https://raw.githubusercontent.com/MagicStack/uvloop/master/.github/workflows/tests.yml); no Windows wheel |
| [httptools](https://pypi.org/pypi/httptools/json) | 0.9.0 (2026-10-09) | none listed | cp314 wheels | |
| [pydantic](https://pypi.org/pypi/pydantic/json) / [pydantic-core](https://pypi.org/pypi/pydantic-core/json) | 2.14.4 / 2.50.5 (2026-11-19) | Yes | cp314 wheels | |
| [pydantic-settings](https://pypi.org/pypi/pydantic-settings/json) | 2.16.4 (2026-12-03) | Yes | pure Python | |
| [sqlalchemy](https://pypi.org/pypi/sqlalchemy/json) | 2.1.10 (2026-12-04) | Yes | cp314 wheels | 2.1 is a new minor series |
| [greenlet](https://pypi.org/pypi/greenlet/json) | 3.5.6 (2026-09-14) | Yes | cp314 wheels | only needed for async SQLAlchemy |
| [alembic](https://pypi.org/pypi/alembic/json) | 1.20.1 (2026-10-22) | Yes | pure Python | [TESTED] autogenerate, upgrade, check, downgrade |
| [psycopg](https://pypi.org/pypi/psycopg/json) / [psycopg-binary](https://pypi.org/pypi/psycopg-binary/json) | 3.3.11 (2026-12-23) | Yes | cp314 wheels | LGPL-3.0 |
| [asyncpg](https://pypi.org/pypi/asyncpg/json) | 0.32.0 (2026-10-06) | Yes | cp314 wheels | |
| [argon2-cffi](https://pypi.org/pypi/argon2-cffi/json) / [bindings](https://pypi.org/pypi/argon2-cffi-bindings/json) | 25.1.0 / 26.2.0 | Yes | abi3 wheels | |
| [pwdlib](https://pypi.org/pypi/pwdlib/json) | 0.4.2 (2026-11-15) | Yes | pure Python | |
| [bcrypt](https://pypi.org/pypi/bcrypt/json) | 5.1.0 (2026-12-01) | Yes | binary wheel installed | |
| [passlib](https://pypi.org/pypi/passlib/json) | **1.9.6 (2026-12-03)** | Yes | pure Python | maintained again, see section 2 |
| [pyjwt](https://pypi.org/pypi/pyjwt/json) | 2.15.1 (2026-09-28) | Yes | pure Python | |
| [python-jose](https://pypi.org/pypi/python-jose/json) | 3.5.0 (2025-05-28) | **No** | pure Python | critical CVE with no fix |
| [joserfc](https://pypi.org/pypi/joserfc/json) / [authlib](https://pypi.org/pypi/authlib/json) | 1.8.0 / 1.10.0 | Yes | pure Python | |
| [cryptography](https://pypi.org/pypi/cryptography/json) | 51.0.1 (2026-12-04) | Yes | abi3 wheels | not needed for HS256 |
| [slowapi](https://pypi.org/pypi/slowapi/json) | 0.1.10 (2026-06-13) | **No** (3.13) | pure Python | works, with a deprecation warning |
| [limits](https://pypi.org/pypi/limits/json) | 5.8.0 (2026-02-05) | Yes | pure Python | |
| [structlog](https://pypi.org/pypi/structlog/json) | 26.1.0 (2026-06-06) | Yes | pure Python | |
| [httpx](https://pypi.org/pypi/httpx/json) / [httpx2](https://pypi.org/pypi/httpx2/json) | 0.29.0 / **2.18.2** | Yes | pure Python | use httpx2, see below |
| [pytest](https://pypi.org/pypi/pytest/json) / [pytest-asyncio](https://pypi.org/pypi/pytest-asyncio/json) | 9.2.0 / 1.5.0 | Yes | pure Python | pytest-asyncio not needed with sync code |
| [testcontainers](https://pypi.org/pypi/testcontainers/json) | 4.16.0 (2026-12-23) | Yes | pure Python | import tested only; needs Docker |
| [neo4j](https://pypi.org/pypi/neo4j/json) driver | 6.4.1 (2026-10-15) | Yes | pure Python | |
| [networkx](https://pypi.org/pypi/networkx/json) | 3.7 (2026-09-21) | Yes | pure Python | excludes 3.14.1 only |
| [scikit-learn](https://pypi.org/pypi/scikit-learn/json) | 1.10.0 (2026-12-09) | Yes | cp314 wheels | |

- OSV returned no known vulnerabilities for the 18 exact versions queried (FastAPI, Starlette, PyJWT, SQLAlchemy, psycopg, cryptography, Pydantic, pwdlib and others). — [OSV API](https://api.osv.dev/v1/query), queried 2026-12-26
- `orjson` 3.13.0 has open advisories on PyPI with no fixed version listed. FastAPI does not need it; leave it out. — [PyPI orjson](https://pypi.org/pypi/orjson/json)
- FastAPI moves very fast: 0.150.0 was released 2026-10-20 and 0.168.5 on 2026-12-25, with several "Breaking Changes" entries between them. — [FastAPI release notes](https://github.com/fastapi/fastapi/blob/master/docs/en/docs/release-notes.md)
- **`httpx` is deprecated for tests.** Starlette 1.11.2's `TestClient` imports `httpx2` first and warns that "Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead". [TESTED: read in the installed source]. HTTPX2 is Pydantic's maintained continuation of HTTPX. — [PyPI httpx2](https://pypi.org/project/httpx2/)

**Annotations (PEP 649/749)**
- In 3.14, annotations are evaluated lazily, so quoting forward references is no longer needed. — [What's New in 3.14](https://docs.python.org/3.14/whatsnew/3.14.html)
- FastAPI fixed `TYPE_CHECKING` annotation handling for 3.14 in PR 14789. — [release notes](https://github.com/fastapi/fastapi/blob/master/docs/en/docs/release-notes.md)
- **[TESTED]** on 3.14.8:

| Case | Result |
|---|---|
| Unquoted forward reference between Pydantic models or SQLAlchemy `Mapped[list[Event]]` | Works |
| SQLAlchemy relationship to a class imported only under `TYPE_CHECKING` | Works |
| Pydantic field type imported only under `TYPE_CHECKING` | Fails: "not fully defined" |
| FastAPI parameter or return type imported only under `TYPE_CHECKING` | Fails |
| SQLAlchemy column type (`Mapped[Decimal]`) imported only under `TYPE_CHECKING` | Fails |
| Reading `cls.__dict__['__annotations__']` directly | Key is missing on 3.14 |

- Adding `from __future__ import annotations` did not change the first five results.

### Inferences
- **Rule for the coding agents:** types used by Pydantic, FastAPI or `Mapped[]` columns must be real imports. Disable Ruff's `TC` (type-checking import) rules for `backend/`, or its autofix will break these files. Do not add `from __future__ import annotations` in new code.
- 3.15 is too new to gain anything here. Move later.
- Host Python is 3.14.8 and the Docker image is 3.14.11. Let `uv` install a matching interpreter from `.python-version`.

### Gaps
- I did not search each project's issue tracker for open 3.14 bugs. The evidence is classifiers, wheels, CI configuration and the smoke test.

## 2. Password hashing

### Takeaway
Use Argon2id through `pwdlib`, as FastAPI's own docs now do. The library default exceeds the OWASP minimum and took about 122 ms per check on this machine.

### Cited Findings
- OWASP: Argon2id with at least 19 MiB memory, 2 iterations, parallelism 1; or 46 MiB with 1 iteration. bcrypt is for legacy systems, with work factor 10 or more and a 72-byte input limit. — [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- FastAPI's tutorial installs `pyjwt` and `pwdlib[argon2]`, uses `PasswordHash.recommended()`, and verifies against a dummy hash when the user does not exist, to reduce timing differences. — [FastAPI JWT tutorial](https://fastapi.tiangolo.com/tutorial/security/oauth2-jwt/)
- NIST SP 800-63B-4: single-factor passwords must be at least 15 characters; allow at least 64; no composition rules; no periodic change; check against a blocklist. — [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html)
- **Passlib correction:** older advice says passlib is dead. It was unmaintained from 1.7.4 (2020), but a new team released 1.9.5 on 2026-11-23 and 1.9.6 on 2026-12-03. — [PyPI passlib](https://pypi.org/project/passlib/)
- **[TESTED]** verification time on this machine (median of 15):

| Settings | Time |
|---|---|
| pwdlib default (64 MiB, t=3, p=4) | 122 ms |
| OWASP 46 MiB, t=1, p=1 | 69 ms |
| OWASP 19 MiB, t=2, p=1 | 20 ms |

- **[TESTED]** `verify_and_update()` returns a new hash when the stored one uses weaker settings.
- Starlette runs `def` endpoints in a pool of 40 threads by default. — [Starlette thread pool](https://github.com/Kludex/starlette/blob/main/docs/threadpool.md)

### Inferences
- Use `PasswordHash.recommended()`; it needs no tuning.
- 40 simultaneous logins x 64 MiB is about 2.5 GiB. Guard hashing with a `threading.Semaphore(4)` and rate-limit login.
- Password policy: 15 to 128 characters, no composition rules, a small bundled common-password list. Enforce the maximum before hashing.
- Passlib is not needed: there are no old hashes to migrate.
- Skip a pepper in v0.1. It adds key-rotation work for little benefit here.

### Gaps
- No timing was taken on the eventual demo machine.

## 3. JWT and user sessions

### Takeaway
Use PyJWT 2.15.1 with HS256 and a session ID checked in PostgreSQL on every request. Avoid python-jose: it has a critical flaw with no fix.

### Cited Findings
- **python-jose:** CVE-2026-85394, critical, algorithm-confusion bypass using DER-encoded public keys, affects all versions up to 3.5.0, no patched version. — [GHSA-3qf3-8w2g-rqmx](https://github.com/advisories/GHSA-3qf3-8w2g-rqmx)
- **PyJWT:** many advisories were published in 2026. The critical one, CVE-2026-102268, was fixed in 2.14.0. — [GHSA-ffc3-869f-jxw9](https://github.com/advisories/GHSA-ffc3-869f-jxw9). Two later ones, including a denial of service (CVE-2026-101918), were fixed in 2.15.0. — [GHSA-42vr-xj54-vc7v](https://github.com/advisories/GHSA-42vr-xj54-vc7v)
- Set the floor at **2.15.0**. OSV lists nothing for 2.15.1. — [OSV](https://api.osv.dev/v1/query)
- joserfc and Authlib also had 2026 advisories, now fixed. — [joserfc](https://github.com/advisories/GHSA-gg9x-qcx2-xmrh), [Authlib](https://github.com/advisories/GHSA-wvwj-cvrp-7pv5)
- OWASP: do not trust the token header to choose the algorithm; require and validate `iss`, `aud` and `exp`; signatures are generally preferred over MACs, because every service that can verify a MAC can also create tokens. — [OWASP REST Security](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html)
- JWT best practice (verify algorithm, strong keys, validate issuer, subject and audience). — [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.txt)
- PyJWT can reject short keys with `enforce_minimum_key_length=True`. — [PyJWT usage](https://github.com/jpadilla/pyjwt/blob/master/docs/usage.rst)
- **[TESTED]** PyJWT 2.15.1 with `algorithms=['HS256']` and required claims rejected: `alg: none`, expired, wrong audience, missing `jti`, integer `sub` and an empty key. **A 5-character key was accepted with only a warning.**
- **[TESTED]** Refresh-token rotation with reuse detection worked: replaying an old token revoked the whole family. RFC 9700 describes this method. — [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.txt)

### Inferences
- **HS256 is right here** because one service both signs and verifies. Move to an asymmetric key only if a second service must verify tokens.
- **Follow the frontend notes** (`frontend_stack_and_auth.md`): JWT in an HttpOnly cookie, 8-hour lifetime, claims `iss`, `aud=threatlens-web`, `sub`, `sid`, `iat`, `exp`, plus a `sessions` row. Logout sets `revoked_at` and works immediately.
- **No refresh tokens in v0.1.** The session row already gives revocation, so refresh adds states without benefit. Add rotation when a mobile client appears.
- Read the role from the database, not the token, so a demotion takes effect at once.
- Settings: reject start-up if the secret is under 32 bytes. Generate it with `openssl rand -hex 32`.

### Gaps
- None that affect the decision.

## 4. Sync or async SQLAlchemy?

### Takeaway
Use **sync** SQLAlchemy with psycopg 3 and plain `def` endpoints. Async was 2 to 4 times faster in my read test, but sync already far exceeds the need and is easier for three coding agents to get right.

### Cited Findings
- FastAPI: "If you just don't know, use normal `def`." Such endpoints run in a thread pool. — [FastAPI async docs](https://fastapi.tiangolo.com/async/)
- SQLAlchemy async needs care to avoid implicit lazy loading, and one `AsyncSession` is not safe for concurrent tasks. — [SQLAlchemy asyncio](https://docs.sqlalchemy.org/en/21/orm/extensions/asyncio.html)
- SQLAlchemy 2.1 made psycopg 3 the default PostgreSQL driver and no longer installs greenlet by default. — [SQLAlchemy 2.1 migration](https://docs.sqlalchemy.org/en/21/changelog/migration_21.html)
- **[TESTED]** one Uvicorn process, 30 concurrent clients, 50-row read, client on the same machine, two rounds:

| Mode | Requests/s | p95 |
|---|---|---|
| Sync, psycopg 3 | 377 / 370 | 131 / 126 ms |
| Async, asyncpg | 726 / 1420 | 54 / 32 ms |
| Async, psycopg 3 | 616 / 723 | 86 / 69 ms |

- **[TESTED]** sync ingestion of 200 events per request: median 63 ms, so roughly 3,000 events/s from one sequential client.

### Inferences
- A demo has a few devices and a few browser tabs, so hundreds of requests per second is ample.
- Detection (scikit-learn, rules) is CPU-bound and sync. One style keeps API and worker code shared.
- The main async risk is an agent writing a blocking call inside `async def`, which freezes the whole server. Sync removes that class of bug.
- Rule: no `async def` endpoints in v0.1, except a future streaming endpoint.
- Settings: `pool_size=10, max_overflow=5, pool_pre_ping=True`, `expire_on_commit=False`, one session per request.

### Gaps
- The benchmark is short and noisy. Use it for scale, not as a published result.

## 5. Event ingestion

### Takeaway
Insert each batch in one transaction with `ON CONFLICT DO NOTHING`, validate events one by one, and return 200 with a result per event. One bad event must never block a batch.

### Cited Findings
- `RETURNING` lists only rows that were actually inserted, so duplicates are the difference. — [PostgreSQL INSERT](https://www.postgresql.org/docs/18/sql-insert.html)
- FastAPI has had a built-in `max_body_size` since 0.164.0 (2026-11-18), settable per app, router or endpoint. It counts bytes even without `Content-Length` and returns 413. The default is unlimited. — [Request body limits](https://fastapi.tiangolo.com/advanced/request-body-limits/)
- 202 means accepted but not completed, and is "intentionally noncommittal". — [RFC 9110 section 15.3.3](https://www.rfc-editor.org/rfc/rfc9110.txt)
- `jsonb` rejects the `\u0000` character. — [PostgreSQL JSON types](https://www.postgresql.org/docs/18/datatype-json.html)
- **[TESTED]** on PostgreSQL 18.7 and 19.0:

| Case | Result |
|---|---|
| 200 new events | 200 accepted |
| Same batch again plus 1 new | 1 accepted, 200 duplicates |
| Same event 3 times inside one batch | 1 stored, no error |
| 501 events (limit 500) | 422 |
| Body over 1 MiB | 413 |
| Timestamp without a time zone | 422 (`AwareDatetime`) |
| **NUL character inside `raw`** | **Unhandled `DataError`; the whole batch fails** |

- **[TESTED, 18.7]** the fix: check each event separately and replace NUL. A batch of one good event, its duplicate, one invalid event and one with NUL gave 2 accepted, 1 duplicate and 1 rejected with its index and reason.
- **[TESTED]** a router with a 1 MiB limit accepted 100 KB while the app default of 64 KiB returned 413 elsewhere.

### Inferences
**Use 200, not 202.** The agent deletes its local copy on this response, so the server must state a finished result: these events are committed. Detection happens later, but storage is complete. This matches `windows_agent_and_testing.md`. (My prototype returned 202; only the code differs.)

**Contract** (from the agent notes, with my additions):
1. `POST /api/v1/agent/events`; the device comes from the credential, never the body.
2. The envelope is strict: bad envelope gives 422. Each event is validated with `TypeAdapter`, giving `accepted`, `duplicates` and `rejected` lists.
3. Uniqueness is `(device_id, event_id)`, not `event_id` alone. Otherwise one device could suppress another's events.
4. Replace NUL recursively before insert.
5. In the same transaction, insert the `ingest_batches` row that queues detection. If the batch has no new events, do not queue it.
6. Limits: 500 events per batch, 1 MiB body, 64 KiB per event.

**Conflicts with sibling notes to settle:**
- *Batch limit:* the agent notes say the server accepts 1,000 events. I suggest 500 on both sides.
- *Gzip:* the agent notes send `Content-Encoding: gzip`. I found no built-in request decompression to rely on, and `max_body_size` counts bytes as received, so a small compressed body could expand hugely. **Leave gzip out of v0.1**, or add a bounded decompressor (`zlib.decompressobj().decompress(data, max_length)`).
- *Event key:* the detection notes mention `event_id` as a primary key. Use the composite unique key.

### Gaps
- Gzip handling was not tested.

## 6. Where should detection run?

### Takeaway
Run one separate worker process that claims batches from PostgreSQL. It is the simplest option that survives a restart, and it needs no new service.

### Cited Findings
- FastAPI points to bigger tools such as Celery for heavy background work, and says `BackgroundTasks` suits small tasks in the same process. — [FastAPI background tasks](https://fastapi.tiangolo.com/tutorial/background-tasks/)
- `SKIP LOCKED` is a PostgreSQL extension of `SELECT`. — [PostgreSQL SELECT](https://www.postgresql.org/docs/18/sql-select.html)
- Procrastinate 3.12.0 needs Python 3.11+ and PostgreSQL 15+. Its README says it is "looking for additional maintainers". — [Procrastinate](https://github.com/procrastinate-org/procrastinate)
- PgQueuer 2.5.0 enqueues in the same transaction as your data and delivers at least once. — [PgQueuer](https://github.com/janbjorge/pgqueuer)
- **[TESTED, 18.7 and 19.0]** a worker was killed with SIGKILL while holding a job. A second worker processed the other 52 jobs meanwhile. After the kill, a new worker picked up the lost job. Result: 53 jobs, 53 unique findings, no duplicates.
- **[TESTED, 18.7]** the lease version: a dead worker's job was reclaimed after the lease expired and marked `dead` after its retries.
- **[TESTED, 18.7]** Procrastinate created its schema and deferred one job on 3.14. Its worker was not run.

| Option | Survives restart | Extra service | Verdict |
|---|---|---|---|
| Inline in the request | Yes, but slows and couples ingestion to detection | None | Reject |
| `BackgroundTasks` | **No**, tasks live in memory | None | Reject for detection |
| **Own table + `SKIP LOCKED`** | Yes | None | **v0.1** |
| Procrastinate / PgQueuer | Yes | None | Good next step for scan jobs with schedules |
| ARQ, Celery, Taskiq | With a durable broker | Redis or RabbitMQ | Too much for v0.1 |

(The verdicts are inferences.)

### Inferences
**Claim query** (tested on a cut-down table):
```sql
UPDATE ingest_batches SET
  status      = CASE WHEN attempts >= 3 THEN 'dead' ELSE 'running' END,
  attempts    = attempts + 1,
  lease_until = now() + interval '60 seconds'
WHERE id = (SELECT id FROM ingest_batches
            WHERE status = 'queued' OR (status = 'running' AND lease_until < now())
            ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 1)
RETURNING id, status, attempts;
```
- The query also returns a row it has just marked `dead`. The worker must check `status` and skip it.
- Prefer the lease to holding a lock for the whole job. With a held lock, a hard crash rolls back the attempt count, so a batch that crashes the worker is retried for ever.
- Make every write repeatable: `findings.dedup_key` is unique, and results plus `status='done'` commit together.
- Poll every 1 second. Skip `LISTEN/NOTIFY` in v0.1.
- Run **exactly one** worker. The detection notes keep correlation state in memory and rebuild it by replaying 15 minutes after a restart.

### Gaps
- Worker throughput with the real rules and model is unknown.

## 7. PostgreSQL version and table design

### Takeaway
Use PostgreSQL 18.7. Version 19.0 is only five weeks old, offers nothing v0.1 needs, and lost its graph query feature before release.

### Cited Findings
- 19.0 was released 2026-11-19. 18.7 is the current 18 release, supported until 2030-11-14. — [PostgreSQL versions](https://www.postgresql.org/versions.json)
- The next scheduled minor release is 2027-02-11. — [PostgreSQL roadmap](https://www.postgresql.org/developer/roadmap/). The project still lists open items to resolve before 19.1. — [PostgreSQL 19 open items](https://wiki.postgresql.org/wiki/PostgreSQL_19_Open_Items)
- Docker tags available: `18.7-trixie`, `18.7-alpine3.25`, `19.0-trixie`. `postgres:latest` now means 19. — [Docker Hub](https://hub.docker.com/_/postgres/tags)
- **Volume path changed in 18:** mount `/var/lib/postgresql`, not `/var/lib/postgresql/data`. — [postgres image docs](https://github.com/docker-library/docs/blob/master/postgres/README.md)
- 18 added `uuidv7()`, enables data checksums by default and deprecates MD5 passwords. — [Release 18](https://www.postgresql.org/docs/18/release-18.html)
- Partitioning is worthwhile when a table would exceed the server's memory, and a unique key on a partitioned table must include the partition key. — [Partitioning](https://www.postgresql.org/docs/18/ddl-partitioning.html)
- **[TESTED, 18.7]** 1.01 million synthetic events (about 400 bytes of `raw` each): table 527 MB, indexes 217 MB, 743 MB total.

| Query on 1.01 M events | Median |
|---|---|
| Latest 50 events for one device | 0.6 ms |
| Failed logons in the last 5 minutes, grouped | 7 ms |
| Counts by category, last 24 hours | 21 ms |

### Inferences
- **No partitioning.** At this size per event, the table reaches this machine's 14 GB of RAM at roughly 19 million events. Partitioning by time would also break the `(device_id, event_id)` unique key.
- Retention: a daily `DELETE` of events older than 30 days, keeping any linked to an incident.

**Schema sketch.** Use `uuid DEFAULT uuidv7()` for IDs that appear in URLs, and `bigint` identity for high-volume rows. Use `text` + `CHECK` instead of PostgreSQL enums, because they are simpler to change in migrations.

```sql
users(id uuid PK, email text, password_hash text, role text CHECK (role IN ('administrator','analyst','user')),
      is_active bool, failed_logins int, locked_until timestamptz, created_at, updated_at)
      -- UNIQUE INDEX ON (lower(email))
sessions(id uuid PK, user_id FK, created_at, expires_at, revoked_at)

devices(id uuid PK, hostname text, os_version text, agent_version text, criticality smallint CHECK (1..5),
        exposure text, owner_user_id FK NULL, status text CHECK (active|revoked), last_seen_at, created_at)
enrolment_tokens(id uuid PK, token_hash bytea UNIQUE, created_by FK, expires_at, used_at, device_id FK NULL)
agent_credentials(id uuid PK, device_id FK, secret_hash bytea, created_at, last_used_at, revoked_at)

ingest_batches(id bigint PK, device_id FK, batch_id uuid, event_count int, received_at,
               status text CHECK (queued|running|done|dead), attempts int, lease_until, last_error text)
               -- INDEX (id) WHERE status IN ('queued','running')
events(id bigint PK, ingest_batch_id FK, device_id FK, event_id uuid,
       occurred_at timestamptz, received_at timestamptz, event_type text, event_code int,
       user_name text, src_ip inet, process_name text, synthetic bool, schema_version smallint, raw jsonb,
       UNIQUE (device_id, event_id))
       -- INDEX (device_id, occurred_at DESC); (event_type, occurred_at DESC); BRIN (received_at)

model_versions(id uuid PK, name, version, algorithm, feature_schema jsonb, params jsonb, metrics jsonb,
               artifact_path, artifact_sha256, sklearn_version, trained_at, is_active bool)
               -- UNIQUE INDEX (name) WHERE is_active
findings(id bigint PK, device_id FK, source text CHECK (rule|ml|correlation), rule_id text NULL,
         model_version_id FK NULL, dedup_key text UNIQUE, severity text, confidence real, anomaly_score real NULL,
         title, evidence jsonb, attack_techniques text[], first_seen, last_seen, event_count int)
finding_events(finding_id FK, event_id bigint FK -> events.id, PRIMARY KEY (finding_id, event_id))

risk_scores(id bigint PK, subject_type text CHECK (finding|device|incident), subject_id text,
            score smallint CHECK (0..100), level text CHECK (LOW|MEDIUM|HIGH|CRITICAL),
            factors jsonb, formula_version text, computed_at)      -- insert only; newest row is current
alerts(id uuid PK, device_id FK, title, level, score, status text CHECK (open|acknowledged|closed),
       incident_id FK NULL, assigned_to FK NULL, created_at, updated_at)
alert_findings(alert_id FK, finding_id FK, PRIMARY KEY (alert_id, finding_id))

incidents(id uuid PK, number bigint identity UNIQUE, title, level,
          state text CHECK (state IN ('new','investigating','contained','resolved','false_positive')),
          assigned_to FK NULL, version int, created_at, updated_at, closed_at, closure_reason)
incident_timeline(id bigint PK, incident_id FK, at, actor_type, actor_id, kind text, from_state, to_state, note)

entities(id bigint PK, kind text, natural_key text, label, properties jsonb, UNIQUE (kind, natural_key))
edges(id bigint PK, src_id FK, dst_id FK, relation text, status text CHECK (verified|inferred),
      confidence real, evidence jsonb, first_seen, last_seen, UNIQUE (src_id, dst_id, relation))
      -- INDEX (dst_id)
audit_log(...)  -- see section 9
```

**Incident transitions**

| From | Allowed to |
|---|---|
| New | Investigating, False Positive |
| Investigating | Contained, Resolved, False Positive |
| Contained | Investigating, Resolved |
| Resolved, False Positive | Investigating (reopen, reason required) |

- Check transitions in one service function, write the timeline row in the same transaction, and use `version` to return 409 on concurrent edits.
- Store evaluation labels in a separate table, as the detection notes ask.
- **One role per user** in v0.1, as a column. Separate `roles` and `permissions` tables are only needed for custom roles.
- A GIN index on `raw` is not needed until someone searches it.

### Gaps
- Only a cut-down version of this schema was run (devices, events, jobs, findings, audit log, edges).

## 8. PostgreSQL alone, or add Neo4j Community?

### Takeaway
PostgreSQL alone. It answered small attack-path queries in a few milliseconds, while Neo4j used about 500 MB of memory when idle. The concept PDF's Neo4j can be recorded as a later option.

### Cited Findings
- **SQL/PGQ is not available in any released PostgreSQL.** It was reverted from the 19 branch on 2026-09-07. — [revert commit notice](https://www.postgresql.org/message-id/E1x3f62-00000003sxF-0zQO@gemulon.postgresql.org). Confirmed on the mailing list: it "will not be in PostgreSQL 19". — [pgsql-general](https://www.postgresql.org/message-id/D84BE2C2-6DD9-4FDB-BCC2-F64866BCAC49%40yesql.se). **Many web pages written during the beta still say 19 has it.**
- Recursive CTEs have built-in cycle detection (`CYCLE ... SET ... USING`). — [WITH queries](https://www.postgresql.org/docs/18/queries-with.html)
- Neo4j's stated minimum is 2 GB RAM, with 16 GB or more recommended, for personal use and development. — [Neo4j requirements](https://neo4j.com/docs/operations-manual/current/installation/requirements/)
- Neo4j Community is GPLv3. — [Neo4j licensing](https://neo4j.com/open-core-and-neo4j/). Role-based access and online backup are described as Enterprise features. — [Neo4j introduction](https://neo4j.com/docs/operations-manual/current/introduction/)
- Current Neo4j is 2026.11.0; its community image is about 391 MB compressed. — [Docker Hub](https://hub.docker.com/_/neo4j/tags)
- The Python driver 6.4.1 supports 3.14. — [neo4j driver](https://github.com/neo4j/neo4j-python-driver)

**[TESTED]** random graphs, all nodes within N hops, median of 20:

| Graph | Depth | PostgreSQL 18.7 | Neo4j 2026.11.0 |
|---|---|---|---|
| 10,000 nodes, 50,000 edges | 2 | 0.3 ms | 13.9 ms |
| | 3 | 0.9 ms | 14.6 ms |
| | 4 | 4.2 ms | 14.6 ms |
| 50,000 nodes, 250,000 edges | 4 | 2.4 ms | not run |

| Memory | Value |
|---|---|
| Neo4j idle, default settings | 503 MB (RSS) |
| Neo4j after loading 10,000 nodes | 680 MB (RSS) |
| PostgreSQL 19, small data | 46 MB (PSS) |
| PostgreSQL 18, after loading 1 M events | 155 MB (PSS) |

**Do not present this as a fair speed contest.** Neo4j had only 20 warm-up queries and untuned memory, and memory was measured differently for each (RSS counts shared memory; PSS divides it). It shows that PostgreSQL is fast enough here, not that Neo4j is slow.

### Inferences
| | PostgreSQL only | Adding Neo4j |
|---|---|---|
| Services to run | None extra | One JVM service |
| Consistency | One transaction | Two stores to keep in step |
| Backup and access control | Already covered | Separate, weaker in Community |
| Query style | Recursive SQL | Cypher, clearer for path patterns |

- The repository's own licence is GPLv3, so Neo4j's licence is not the blocker. Cost and complexity are.
- Load a subgraph into NetworkX when an algorithm is needed, such as shortest weighted path. Keep it out of request handling for large graphs.
- Put all graph access behind one module (`graph/service.py`) so the store can be replaced.

**Add Neo4j when any of these is true:**
1. Path queries need more than about 5 hops, or p95 exceeds 500 ms on real data with proper indexes.
2. The graph passes about 1 million edges with frequent traversal.
3. Analysts need free-form path patterns that are painful in SQL.
4. Cloud identity graphs become a main feature.

(These thresholds are judgement calls.) Also check whether SQL/PGQ returns in PostgreSQL 20 first.

### Gaps
- Real attack graphs have hub nodes, which are harder than random graphs. Retest with realistic data.

## 9. Rate limiting, audit log, secrets and TLS

### Takeaway
All four can be done without extra services: in-memory limits for one API process, an audit table the application cannot alter, secret files, and Caddy for HTTPS.

### Cited Findings
**Rate limiting**
- slowapi supports memory, Redis and Memcached, and needs a `request` argument in every limited endpoint. — [slowapi](https://github.com/laurentS/slowapi)
- `limits` offers in-memory, Redis, Memcached and MongoDB storage, and no PostgreSQL storage in its list. — [limits](https://github.com/alisaifee/limits)
- **[TESTED]** slowapi works on 3.14 but uses `asyncio.iscoroutinefunction`, which its warning says is removed in 3.16.
- **[TESTED]** a small FastAPI dependency built directly on `limits` returned 429 with `Retry-After`.
- Uvicorn trusts forwarded headers only from `--forwarded-allow-ips` (default is local addresses). `*` trusts everyone. — [Uvicorn settings](https://uvicorn.dev/settings/)
- OWASP: count failed logins per account, not per source IP, and avoid lockout becoming a denial of service. — [OWASP Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

**Audit log**
- OWASP: use a separate, restricted database account for log data where possible, build in tamper detection, and never log passwords or access tokens. — [OWASP Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- A table's owner can always restore its own privileges, so `REVOKE` alone does not restrict the owner. — [PostgreSQL privileges](https://www.postgresql.org/docs/18/ddl-priv.html)
- **[TESTED, 18.7 and 19.0]** with grants plus triggers:

| Action on `audit_log` | Application role | Superuser |
|---|---|---|
| INSERT | Allowed | not tested |
| UPDATE, DELETE, TRUNCATE | Blocked (no privilege) | Blocked by trigger |
| Disable the trigger | Blocked | Possible (not tested) |

**Secrets and TLS**
- Docker: environment variables can be visible to all processes and leak into logs; Compose secrets mount as files in `/run/secrets/`. — [Compose secrets](https://docs.docker.com/compose/how-tos/use-secrets/)
- Caddy serves local host names over HTTPS automatically with its own CA. Installing the root may fail inside containers. — [Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https)
- mkcert's last release is v1.4.4 from 2022. Its `rootCA-key.pem` can be used to intercept your traffic, so never share it. — [mkcert](https://github.com/FiloSottile/mkcert)

### Inferences
**Rate limits** (use `limits` directly, about 15 lines; starting values):

| Scope | Limit | Key |
|---|---|---|
| Login | 10/minute | client IP |
| Login failures | lock 15 minutes after 10 | account, stored in `users` |
| Enrolment | 5/minute | client IP |
| Agent events | 120/minute | credential ID |
| Dashboard API | 300/minute | user ID |

Pitfalls:
- In-memory counters are per process and reset on restart. Run **one** API process. With several workers the real limit multiplies.
- Behind Caddy, every user shares Caddy's IP unless Uvicorn trusts Caddy's address. Set that address, never `*`.
- A failed-login lock tells attackers an account exists. Return the same 401 message.

**Audit log**
```sql
audit_log(id bigint identity PK, at timestamptz DEFAULT now(), actor_type text, actor_id text,
          action text, target_type text, target_id text, outcome text, ip inet, request_id uuid, detail jsonb)
```
- Two database roles: `tl_owner` owns tables and runs migrations; `tl_app` runs the API and worker. `tl_app` gets only `SELECT, INSERT` here.
- Triggers block UPDATE, DELETE and TRUNCATE for everyone else.
- Write the audit row in the same transaction as the change. Failed logins and denied requests need their own transaction, because the main one rolls back.
- Record: login success and failure, logout, user and role changes, enrolment, credential revocation, alert and incident changes, rule or model activation, exports.
- State the limit honestly: a database superuser can still tamper. A hash chain would be a good stretch goal.
- Keep application logs (structlog, JSON, with `request_id`) separate from the audit log.

**Secrets:** `pydantic-settings` with `SecretStr`, `secrets_dir="/run/secrets"` in containers and an ignored `.env` for local runs. Commit `.env.example` only. **The repository's `.gitignore` is currently empty: add `.env`, `secrets/`, `*.pem`, `*.key` before any secret exists.** Add a gitleaks or Trivy secret scan to CI.

**TLS:** in development, plain HTTP on localhost is fine. For the demo, Caddy serves the built frontend and proxies `/api`. Export Caddy's root certificate and give it to the agent through `--ca-file`. Use Caddy or mkcert, not both.

### Gaps
- Caddy was not run.

## 10. RBAC and agent credentials

### Takeaway
Endpoints declare a permission, not a role. Agents use a different credential type, router and dependency, so neither kind of credential works on the other's routes.

### Cited Findings
- The concept PDF asks for RBAC that separates administrator, analyst and user privileges (ThreatLens_Project_Concept.pdf, section 9, in the repository root).
- **[TESTED]** with the pattern below:

| Request | administrator | analyst | user | no valid token |
|---|---|---|---|---|
| Manage users | 200 | 403 | 403 | 401 |
| Change incident | 200 | 200 | 403 | 401 |

- **[TESTED]** an agent credential on a user route returned 401, and a user token on an agent route returned 401.

### Inferences
```python
class Permission(StrEnum):
    INCIDENT_WRITE = "incident:write"
    USER_MANAGE = "user:manage"

def require(p: Permission):
    def dep(user: Annotated[User, Depends(current_user)]) -> User:
        if p not in ROLE_PERMISSIONS[user.role]:
            raise HTTPException(403)
        return user
    return dep

@router.patch("/{id}", dependencies=[Depends(require(Permission.INCIDENT_WRITE))])
```

| Permission | Administrator | Analyst | User |
|---|---|---|---|
| View overview, devices, alerts, incidents | All | All | Own devices only |
| View raw events | Yes | Yes | No |
| Acknowledge or close alerts | Yes | Yes | No |
| Create, assign, change incidents | Yes | Yes | No |
| Set device criticality | Yes | Yes | No |
| Enrol or revoke devices | Yes | No | No |
| Manage users and roles | Yes | No | No |
| Manage rules, activate models | Yes | No | No |
| Read audit log | Yes | No | No |

- "Own devices only" must be a filter in the query (`devices.owner_user_id`), not a check afterwards. Return 404, not 403, for another user's device.
- No public sign-up. The first administrator comes from a CLI command; administrators create other accounts. **The frontend already has a `Signup.tsx` page, so this needs a decision.** Prevent removal of the last active administrator.
- Add one test that lists every route and fails if it has no permission and is not on a public allowlist.

**Agent credentials** (details are in `windows_agent_and_testing.md`, section 6):
- Format `tld_<credential_id>_<secret>`. Store SHA-256 of the 256-bit secret and compare with `hmac.compare_digest`. A slow password hash is not needed for random secrets.
- Take the device from the credential. Check `revoked_at` on every request.
- Agent routes live under `/api/v1/agent`, ignore cookies, and need no CSRF check. User routes ignore bearer headers.

### Gaps
- What a "user" should see is not defined in the PDF. "Own devices" is my interpretation; the team should confirm.

## 11. Docker Compose, packaging and repository layout

### Takeaway
Run PostgreSQL in Compose and the API either natively or in Compose. Use `uv` with separate projects for backend and agent, and split the backend by feature so three coding agents rarely touch the same file.

### Cited Findings
- Compose can wait for `service_healthy` and for `service_completed_successfully`. — [Startup order](https://docs.docker.com/compose/how-tos/startup-order/)
- Watch actions include `sync`, `rebuild` and `sync+restart`. The container user must be able to write to the target path, so use `COPY --chown`. — [Compose watch](https://docs.docker.com/compose/how-tos/file-watch/)
- uv's Docker guide pins `ghcr.io/astral-sh/uv:0.14.0`, uses `uv sync --locked`, installs dependencies before the source, and excludes `.venv/` from sync. — [uv Docker guide](https://docs.astral.sh/uv/guides/integration/docker/)
- uv workspaces use one lockfile and one `requires-python`, and do not suit members with conflicting requirements. — [uv workspaces](https://docs.astral.sh/uv/concepts/projects/workspaces/)
- `python:3.14.11-slim-trixie` is about 44 MB compressed. — [Docker Hub](https://hub.docker.com/_/python/tags)
- Current releases: uv 0.14.0, Ruff 0.17.8, mypy 2.5.0. — [uv](https://pypi.org/pypi/uv/json), [Ruff](https://pypi.org/pypi/ruff/json), [mypy](https://pypi.org/pypi/mypy/json)

### Inferences
**Docker access:** run `sudo usermod -aG docker $USER` and log in again, or use rootless Docker. Membership of the `docker` group is effectively root access, so this is the user's decision.

**Compose sketch (not run):**
```yaml
services:
  db:
    image: postgres:18.7-trixie
    environment: { POSTGRES_USER: tl_owner, POSTGRES_DB: threatlens, POSTGRES_PASSWORD_FILE: /run/secrets/db_owner_password }
    secrets: [db_owner_password]
    volumes: [pgdata:/var/lib/postgresql]        # 18+: not .../data
    ports: ["127.0.0.1:5432:5432"]               # never 0.0.0.0
    healthcheck: { test: ["CMD-SHELL", "pg_isready -U tl_owner -d threatlens"], interval: 5s, retries: 10 }
  migrate:
    build: ../backend
    command: alembic upgrade head                # connects as tl_owner
    depends_on: { db: { condition: service_healthy } }
  api:
    build: ../backend
    command: uvicorn app.main:app --host 0.0.0.0 --port 8000
    depends_on: { migrate: { condition: service_completed_successfully } }
    develop:
      watch:
        - { action: sync+restart, path: ../backend/app, target: /app/app }
        - { action: rebuild, path: ../backend/uv.lock }
  worker:
    build: ../backend
    command: python -m app.worker
    depends_on: { migrate: { condition: service_completed_successfully } }
  caddy:
    image: caddy:2.11.9
    profiles: [demo]
    ports: ["443:443"]
volumes: { pgdata: {} }
secrets: { db_owner_password: { file: ./secrets/db_owner_password } }
```
`api` and `worker` also need the `tl_app` password and the JWT secret. The first migration creates `tl_app`. The Dockerfile should use `python:3.14-slim-trixie`, copy `uv` from its pinned image, and run as a non-root user.

**Fastest daily loop:** only `db` in Compose, with `uv run fastapi dev` and `uv run python -m app.worker` on the host.

**uv, not pip:** exact versions in a lockfile matter because FastAPI changes weekly. Keep **separate projects** (`backend/`, `agents/windows/`), because the agent needs Windows-only packages and a shared lockfile would be a constant merge conflict.

**Layout:**
```
backend/
  pyproject.toml  uv.lock  .python-version  alembic/
  app/
    main.py            only creates the app and includes routers
    worker.py          claim loop only
    core/              config, db, security, permissions, audit, rate limits, errors
    modules/
      auth/  users/  devices/  ingest/  events/
      detection/  risk/  alerts/  incidents/  graph/  dashboard/
        each: models.py  schemas.py  service.py  router.py
  tests/               same structure
shared/openapi.json    generated from app.openapi(), never edited by hand
```
The frontend notes assume `backend/app/schemas/*.py`. Per-module schemas work equally well, because the export reads `app.openapi()`.

**Work split for three agents:**

| Agent | Owns |
|---|---|
| A: platform | `core/`, `auth`, `users`, `devices`, Compose, all Alembic migrations |
| B: pipeline | `ingest`, `events`, `detection`, `risk`, `graph`, `worker.py`, `agents/windows/` |
| C: product | `alerts`, `incidents`, `dashboard`, `frontend/` |

Rules that prevent conflicts:
1. **First, one agent alone** commits the skeleton: config, database session, all tables with one migration, permission enum, event schema and empty routers. The others start after that.
2. Only agent A creates migrations. Others request schema changes. Two agents generating revisions would create multiple Alembic heads; CI should fail unless `alembic heads` prints one.
3. Modules call each other through `service.py`, never by importing another module's models for writing.
4. Each agent uses its own git worktree, branch and database name.
5. `uv.lock` and `shared/openapi.json` conflicts are fixed by regenerating, not by hand.

**Tests:** use real PostgreSQL, not SQLite, because the design depends on `ON CONFLICT`, `jsonb`, `inet` and `SKIP LOCKED`. Roll back each test's transaction; use `TRUNCATE` for worker tests. testcontainers needs working Docker access.

**Build order:** skeleton and migration; login, sessions and RBAC; enrolment; ingestion; worker with one rule end to end; risk and alerts; incidents; Isolation Forest; graph view.

### Gaps
- The Dockerfile, Compose file, watch mode and testcontainers were not run, because Docker was not accessible.
