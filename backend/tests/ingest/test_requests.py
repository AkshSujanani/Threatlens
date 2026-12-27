from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.contracts.enums import DeviceKind
from app.models import IngestBatch, StoredEvent
from tests.ingest.support import agent, client, envelope
from tests.test_event_contracts import INVALID, VALID, load, valid_event

URL = "/api/v1/agent/events"


@pytest.mark.parametrize("path", VALID + INVALID, ids=lambda p: p.stem)
def test_golden_requests(db: Session, path: Path) -> None:
    case = load(path)
    body = case.get("batch", case)
    result = client(db, agent(db, DeviceKind(case.get("device_kind", "endpoint")))).post(
        URL, json=body
    )
    assert result.status_code == 200, result.text
    rejected = [case["expected_rejection"]] if path in INVALID else []
    assert result.json()["rejected"] == rejected
    assert len(result.json()["accepted"]) == len(body["events"]) - len(rejected)
    if "nul_character" in path.name:
        assert db.scalars(select(StoredEvent)).one().payload["service"]["name"] == "BadName"


def test_limits(db: Session) -> None:
    api = client(db, agent(db))
    for encoding in ("gzip", "identity", ""):
        assert (
            api.post(URL, headers={"Content-Encoding": encoding}, content=b"\x1f\x8b").status_code
            == 415
        )
    assert api.post(URL, content=b" " * (1048576 + 1)).status_code == 413
    assert api.post(URL, json=envelope(*([{}] * 501))).status_code == 422
    assert api.post(URL, json=envelope({}) | {"schema_version": "1"}).status_code == 422


def test_dedup_and_no_empty_batch(db: Session) -> None:
    one = client(db, agent(db))
    e = valid_event("4624")
    result = one.post(URL, json=envelope(e, e, None))
    assert result.json() == {
        "accepted": [e["event_id"]],
        "duplicates": [e["event_id"]],
        "rejected": [{"index": 2, "event_id": None, "code": "invalid_event"}],
    }
    assert not one.post(URL, json=envelope(e)).json()["accepted"]
    assert db.scalars(select(IngestBatch)).one().event_count == 1
    assert client(db, agent(db)).post(URL, json=envelope(e)).json()["accepted"] == [e["event_id"]]
    assert len(db.scalars(select(StoredEvent)).all()) == 2
    sim = client(db, agent(db, DeviceKind.SIMULATOR))
    assert sim.post(URL, json=envelope(e)).json()["rejected"][0]["code"] == "synthetic_mismatch"
