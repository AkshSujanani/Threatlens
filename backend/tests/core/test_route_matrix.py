"""Every route, called by every kind of caller, on a real database."""

import re
from typing import Any

import pytest
from sqlalchemy import func, update
from sqlalchemy.orm import Session

from app.contracts.enums import Role
from app.core.permissions import ROLE_PERMISSIONS, Permission
from app.modules.devices.models import AgentCredential
from tests.core.support import API, add_credential, add_device, new_client, sign_in
from tests.test_api_contract import ID, REQUESTS
from tests.test_route_permissions import AGENT, EXPECTED, PUBLIC


def access(method: str, path: str) -> Permission | str:
    """Look a sample request up in the route table."""
    template = re.sub(rf"/(\w+)s/{ID}", r"/\1s/{\1_id}", path.split("?")[0])
    return EXPECTED[method, f"{API}{template}"]


def requests_with(kind: type[Permission] | str) -> list[tuple[str, str, Any, Permission | str]]:
    found = [(method, path, body, access(method, path)) for method, path, body in REQUESTS]
    if isinstance(kind, str):
        return [item for item in found if item[3] == kind and not isinstance(item[3], Permission)]
    # Logout comes last, because it ends the session that the other calls use.
    return sorted(
        (item for item in found if isinstance(item[3], Permission)),
        key=lambda item: item[1] == "/auth/logout",
    )


def test_the_samples_cover_the_route_table() -> None:
    assert {access(method, path) for method, path, _ in REQUESTS} == set(EXPECTED.values())


@pytest.mark.parametrize("role", Role)
def test_each_role_gets_exactly_its_routes(role: Role, db: Session) -> None:
    client = sign_in(db, role).client
    for method, path, body, permission in requests_with(Permission):
        response = client.request(method, f"{API}{path}", json=body)
        label = f"{method} {path}: {response.status_code} {response.text}"
        if permission in ROLE_PERMISSIONS[role]:
            # The sample ID does not exist. 501 is a pipeline route that is still a stub.
            assert response.status_code in {200, 201, 204, 404, 501}, label
        else:
            assert response.status_code == 403, label


def test_agents_reach_only_agent_routes(db: Session) -> None:
    credential = add_credential(db, add_device(db))
    client = new_client()
    client.headers["Authorization"] = f"Bearer {credential}"
    for method, path, body, _ in requests_with(Permission):
        assert client.request(method, f"{API}{path}", json=body).status_code == 401, path
    for method, path, body, _ in requests_with(AGENT):
        assert client.request(method, f"{API}{path}", json=body).status_code in {200, 204, 501}

    db.execute(update(AgentCredential).values(revoked_at=func.now()))
    db.commit()
    for method, path, body, _ in requests_with(AGENT):
        assert client.request(method, f"{API}{path}", json=body).status_code == 401, path


def test_public_routes_answer_without_credentials() -> None:
    client = new_client()
    codes = {
        path: client.request(method, f"{API}{path}", json=body).status_code
        for method, path, body, _ in requests_with(PUBLIC)
    }
    assert codes == {"/auth/login": 401, "/health": 200, "/agent/enrol": 401}
