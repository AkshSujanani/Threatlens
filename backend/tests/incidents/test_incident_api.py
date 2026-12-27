from concurrent.futures import ThreadPoolExecutor
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.contracts.enums import IncidentState
from app.modules.alerts.models import Alert
from app.modules.alerts.service import raise_or_update_alert
from app.modules.devices.models import Device
from app.modules.incidents.models import Incident
from app.modules.incidents.service import promote_if_needed
from tests.core.support import (
    API,
    Person,
    add_device,
    add_finding,
    assert_error,
    audit_rows,
    risk_of,
)

ALLOWED = {
    ("new", "investigating"),
    ("new", "false_positive"),
    ("investigating", "contained"),
    ("investigating", "resolved"),
    ("investigating", "false_positive"),
    ("contained", "investigating"),
    ("contained", "resolved"),
    ("resolved", "investigating"),
    ("false_positive", "investigating"),
}


def add_alert(db: Session, device: Device, score: float = 57.0, entity: str = "alice") -> Alert:
    alert = raise_or_update_alert(db, add_finding(db, device, entity=entity), risk_of(score))
    db.commit()
    return alert


def add_incident(db: Session, device: Device | None = None) -> Incident:
    incident = promote_if_needed(db, add_alert(db, device or add_device(db)))
    assert incident is not None
    db.commit()
    return incident


def patch(person: Person, incident: Incident, **body: Any) -> Any:
    return person.client.patch(f"{API}/incidents/{incident.id}", json=body)


@pytest.mark.parametrize("before", IncidentState)
@pytest.mark.parametrize("after", IncidentState)
def test_transition_table(
    analyst: Person, db: Session, before: IncidentState, after: IncidentState
) -> None:
    incident = add_incident(db)
    db.execute(update(Incident).values(state=before))
    db.commit()
    response = patch(analyst, incident, version=1, state=after, note="because")
    if (before, after) in ALLOWED:
        assert (response.json()["state"], response.json()["version"]) == (after, 2)
    else:
        assert_error(response, 409, "illegal_transition")
        db.rollback()
        assert db.scalars(select(Incident.version)).one() == 1


def test_full_life_cycle(analyst: Person, db: Session) -> None:
    incident = add_incident(db)
    body = patch(analyst, incident, version=1, state="investigating", assign_to_me=True).json()
    assert body["assigned_to"] == {"id": str(analyst.id), "email": analyst.user.email}
    body = patch(analyst, incident, version=2, state="resolved", note="Password reset").json()
    assert body["closure_reason"] == "Password reset"
    assert body["closed_at"] is not None

    response = patch(analyst, incident, version=3, state="investigating")
    assert_error(response, 422, "reason_required")
    body = patch(analyst, incident, version=3, state="investigating", note="It is back").json()
    assert (body["version"], body["closed_at"], body["closure_reason"]) == (4, None, None)

    entries = [(e["kind"], e["to_state"], e["note"], e["actor_label"]) for e in body["timeline"]]
    email = analyst.user.email
    assert entries == [
        ("created", "new", None, "System"),
        ("alert_added", None, "Repeated failed logons", "System"),
        ("state_changed", "investigating", None, email),
        ("assigned", None, None, email),
        ("state_changed", "resolved", "Password reset", email),
        ("state_changed", "investigating", "It is back", email),
    ]
    rows = audit_rows(db, "incident.update")
    assert [(row.detail["from"], row.detail["to"]) for row in rows] == [
        ("new", "investigating"), ("investigating", "resolved"), ("resolved", "investigating"),
    ]  # fmt: skip


def test_stale_version_is_a_409(analyst: Person, administrator: Person, db: Session) -> None:
    incident = add_incident(db)
    assert patch(analyst, incident, version=1, state="investigating").status_code == 200
    response = patch(administrator, incident, version=1, state="contained")
    assert_error(response, 409, "version_conflict")
    # Even a change that would be legal in both states is refused.
    response = patch(administrator, incident, version=1, assign_to_me=True)
    assert_error(response, 409, "version_conflict")
    assert patch(administrator, incident, version=2, state="contained").status_code == 200


def test_parallel_edits_have_one_winner(analyst: Person, db: Session) -> None:
    incident = add_incident(db)
    with ThreadPoolExecutor(4) as pool:
        futures = [
            pool.submit(patch, analyst, incident, version=1, state="investigating")
            for _ in range(4)
        ]
    assert sorted(future.result().status_code for future in futures) == [200, 409, 409, 409]


def test_notes(analyst: Person, db: Session) -> None:
    incident = add_incident(db)
    url = f"{API}/incidents/{incident.id}/notes"
    response = analyst.client.post(url, json={"note": "<img src=x onerror=alert(1)>"})
    assert response.status_code == 201
    entry = response.json()
    assert (entry["kind"], entry["note"]) == ("note_added", "<img src=x onerror=alert(1)>")
    assert entry["actor_label"] == analyst.user.email
    detail = analyst.client.get(f"{API}/incidents/{incident.id}").json()
    assert detail["timeline"][-1] == entry
    assert detail["version"] == 1  # a note never conflicts with an edit
    assert len(audit_rows(db, "incident.add_note")) == 1
    response = analyst.client.post(f"{API}/incidents/{uuid4()}/notes", json={"note": "x"})
    assert_error(response, 404, "not_found")


def test_manual_promotion(analyst: Person, db: Session) -> None:
    device = add_device(db)
    low, medium = add_alert(db, device, 10.0, "a"), add_alert(db, device, 32.0, "b")

    def create(*ids: Any, **extra: Any) -> Any:
        body = {"alert_ids": [str(i) for i in ids], **extra}
        return analyst.client.post(f"{API}/incidents", json=body)

    assert_error(create(low.id, uuid4()), 404, "not_found")
    response = create(low.id, medium.id, low.id, title="Odd logons")
    assert response.status_code == 201
    body = response.json()
    assert (body["title"], body["state"], body["alert_count"]) == ("Odd logons", "new", 2)
    assert (body["risk_score"], body["risk_level"]) == (32.0, "MEDIUM")
    assert [alert["risk_score"] for alert in body["alerts"]] == [32.0, 10.0]
    assert body["alerts"][0]["incident_number"] == body["number"]
    assert_error(create(medium.id), 409, "already_in_incident")
    [row] = audit_rows(db, "incident.create")
    assert row.actor_id == str(analyst.id)


def test_user_sees_incidents_only_through_owned_devices(
    user: Person, analyst: Person, db: Session
) -> None:
    mine, other = add_device(db, owner_id=user.id), add_device(db, hostname="other")
    hidden = add_incident(db, other)
    ids = [str(add_alert(db, mine, 10.0).id), str(add_alert(db, other, 20.0, "bob").id)]
    shared = analyst.client.post(f"{API}/incidents", json={"alert_ids": ids}).json()
    assert shared["alert_count"] == 2

    [listed] = user.client.get(f"{API}/incidents").json()["items"]
    assert (listed["id"], listed["alert_count"]) == (shared["id"], 1)
    detail = user.client.get(f"{API}/incidents/{shared['id']}").json()
    assert [alert["device_id"] for alert in detail["alerts"]] == [str(mine.id)]
    assert_error(user.client.get(f"{API}/incidents/{hidden.id}"), 404, "not_found")
    assert_error(patch(user, hidden, version=1, state="investigating"), 403, "forbidden")


def test_list_filters_and_pages(analyst: Person, db: Session) -> None:
    incidents = [add_incident(db) for _ in range(3)]
    patch(analyst, incidents[0], version=1, state="investigating")

    def numbers(query: str) -> list[int]:
        items = analyst.client.get(f"{API}/incidents?{query}").json()["items"]
        return [item["number"] for item in items]

    assert numbers("") == [3, 2, 1]
    assert numbers("state=investigating") == [1]
    assert numbers("risk_level=LOW") == []
    cursor = analyst.client.get(f"{API}/incidents?limit=2").json()["next_cursor"]
    assert numbers(f"limit=2&cursor={cursor}") == [1]
