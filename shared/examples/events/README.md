# Golden event files

These files are the contract between the agent and the backend. The agent's normaliser must
produce the `valid_*` events, and the backend must accept them. Change them only together with
`backend/app/contracts/events.py`.

- `valid_*.json` is a complete `POST /api/v1/agent/events` body from an `endpoint` device.
- `invalid_*.json` wraps a body in `batch`. Event 0 is good and must still be accepted; event 1
  must produce `expected_rejection`. `device_kind` is the kind of the sending device.
- `valid_nul_character.json` contains `\u0000`. The event is valid and must be accepted, with
  the NUL replaced before it is stored, because PostgreSQL `jsonb` cannot hold it.
- An absent field and a `null` field mean the same thing. These files omit absent fields.

## Event IDs

- Log events: `uuid5(NS, "device_id|channel|record_id|SystemTime|code")`, where
  `NS = uuid5(NAMESPACE_DNS, "events.threatlens.invalid")` = `d84cbfb2-3770-54f8-89fd-b2d1fbf69df2`.
  `SystemTime` is the raw text from the log. In these files it is `occurred_at` with a
  seven-digit fraction (`2026-12-26T09:41:07.1234560Z`) and the device ID is
  `0198f3a0-0000-7000-8000-000000000001`.
- Polled and agent events: a stored `uuid7()`. The two IDs here are fixed examples.

## Rules exercised

| Rule | File |
|---|---|
| TL-AUTH-001, TL-AUTH-002 | `valid_4625_logon_failure.json` (one event each; tests repeat it to reach the threshold) |
| TL-AUTH-003 | the file above, then `valid_4624_logon_success.json` |
| TL-ACCT-001, TL-ACCT-002 | `valid_4720_user_created.json`, `valid_4732_group_member_added.json` |
| TL-SVC-001 | `valid_4697_7045_service_installed.json` (one install seen twice: count it once) |
| TL-TASK-001 | `valid_4698_task_created.json` |
| TL-LOG-001 | `valid_1102_104_log_cleared.json` |
| TL-PROC-001, TL-PS-001 | `valid_4688_process_started.json` |
| TL-DEF-001 | `valid_defender_protection.json` (5001 matches; 5007 and 1116 do not) |
| TL-POL-001 | `valid_4719_audit_policy_changed.json` |
| none | `valid_4672_privileged_logon.json`, `valid_connection_observed.json`, `valid_collection_gap.json` |
