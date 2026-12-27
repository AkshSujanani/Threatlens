# ThreatLens Windows Endpoint Agent & Simulator

Separate `uv` project for the ThreatLens v0.1 Windows endpoint agent (`threatlens_agent`) and
deterministic synthetic event generator (`threatlens_sim`).

## Key properties

- Python `>=3.14,<3.15`.
- Collects **Security** (`4624, 4625, 4672, 4688, 4697, 4698, 4719, 4720, 4732, 1102`),
  **System** (`7045, 104`), and **Microsoft-Windows-Windows Defender/Operational**
  (`1116, 5001, 5007, 5010, 5012`).
- Single-writer SQLite WAL outbox (`synchronous=FULL`, 100,000 rows / 100 MiB cap, priority
  eviction preserving `audit_log`, `security_control`, and `authentication` over `network`).
- `httpx2` transport with explicit `--ca-file`, **no `--insecure` flag**, **no gzip**,
  no inbound listening port, and no remote command channel.
- Command lines default to `none` (computes `process.encoded_command` in memory, then discards
  arguments). Opt-in `redacted` mode aggressively scrubs secrets before SQLite persistence.
- Unknown usernames on `4625` (`0xC0000064`) are replaced with `"hash:<hex>"` keyed by a
  per-device secret.
- Credentials stored in `credential_store.py` (never `secrets.py`) using machine-scope DPAPI
  with `SYSTEM` + `Administrators` ACL on Windows, or a `0600` file backend for Linux simulation.
- Replays always set `synthetic=true`, derive deterministic UUIDv5 IDs, and never transmit
  ground-truth labels.

## Development commands

```bash
uv sync --locked
uv run ruff format --check .
uv run ruff check .
uv run mypy --platform win32 --python-version 3.14 src tests
uv run pytest
```

## Audit policy setup (Windows, elevated)

The agent never modifies audit policy. On an owned test machine, run:

```powershell
./scripts/setup-audit-policy.ps1
# Revert later:
./scripts/restore-audit-policy.ps1
```

## Simulator & Replay

```bash
uv run python -m threatlens_sim generate --scenario persistence --seed 42 --out ../../sample-data
uv run threatlens-agent replay ../../sample-data/persistence.jsonl --speed 0 --shift-to-now
```
