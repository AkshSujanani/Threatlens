"""Administration commands: `uv run python -m app.cli --help`.

There is no `/users` API (R37), so accounts are managed here. Passwords are read from a hidden
prompt or from standard input, never from an argument, where other processes could see them.
"""

import argparse
import getpass
import sys
from collections.abc import Sequence
from datetime import timedelta
from pathlib import Path

from psycopg import Connection as PsycopgConnection
from sqlalchemy import CursorResult, delete, exists, func, select
from sqlalchemy.orm import Session

from app.contracts.enums import Role
from app.contracts.pipeline import AuditTarget
from app.core.audit import CLI_ACTOR, SUCCESS, write_audit
from app.core.config import AppDatabasePassword
from app.core.db import get_engine, get_sessionmaker
from app.modules.alerts.models import Alert, AlertFinding
from app.modules.auth import service as auth
from app.modules.detection.models import FindingEvent
from app.modules.detection.training import train_model as run_training
from app.modules.events.models import StoredEvent

EVENT_RETENTION = timedelta(days=30)
DELETE_CHUNK = 10_000


def _read_new_password(from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    password = getpass.getpass("New password: ")
    if getpass.getpass("Repeat it: ") != password:
        raise ValueError("the two passwords differ")
    return password


def create_user(args: argparse.Namespace) -> None:
    password = _read_new_password(args.password_stdin)
    with get_sessionmaker().begin() as db:
        user = auth.create_user(db, CLI_ACTOR, args.email, password, Role(args.role))
        print(f"Created {user.role.value} {user.email}")


def set_role(args: argparse.Namespace) -> None:
    with get_sessionmaker().begin() as db:
        user = auth.set_role(db, CLI_ACTOR, args.email, Role(args.role))
        print(f"{user.email} is now {user.role.value}")


def disable_user(args: argparse.Namespace) -> None:
    with get_sessionmaker().begin() as db:
        user = auth.set_active(db, CLI_ACTOR, args.email, False)
        print(f"Disabled {user.email} and ended every session")


def enable_user(args: argparse.Namespace) -> None:
    with get_sessionmaker().begin() as db:
        user = auth.set_active(db, CLI_ACTOR, args.email, True)
        print(f"Enabled {user.email}")


def retention_cleanup(_args: argparse.Namespace) -> None:
    """Run daily. Works in chunks, so it never holds a long lock while events arrive."""
    deleted = 0
    while True:
        with get_sessionmaker().begin() as db:
            count = delete_expired_events(db, DELETE_CHUNK)
        deleted += count
        if count < DELETE_CHUNK:
            break
    with get_sessionmaker().begin() as db:
        target = AuditTarget(type="events", id=None)
        detail = {"deleted": deleted, "older_than_days": EVENT_RETENTION.days}
        write_audit(db, CLI_ACTOR, "retention.cleanup", target, SUCCESS, detail)
    print(f"Deleted {deleted} events received more than {EVENT_RETENTION.days} days ago")


def delete_expired_events(db: Session, limit: int) -> int:
    """Delete old events, but keep the evidence of every alert that is in an incident.

    Age is measured from `received_at`, because replayed events can carry old `occurred_at` times.
    """
    in_an_incident = exists().where(
        FindingEvent.event_id == StoredEvent.id,
        AlertFinding.finding_id == FindingEvent.finding_id,
        Alert.id == AlertFinding.alert_id,
        Alert.incident_id.is_not(None),
    )
    expired = (
        select(StoredEvent.id)
        .where(StoredEvent.received_at < func.now() - EVENT_RETENTION, ~in_an_incident)
        .limit(limit)
    )
    result = db.execute(delete(StoredEvent).where(StoredEvent.id.in_(expired)))
    assert isinstance(result, CursorResult)  # noqa: S101 - narrows the type
    return result.rowcount


def set_app_db_password(_args: argparse.Namespace) -> None:
    """Deployment only. Migration 0001 creates `tl_app` without a password."""
    password = AppDatabasePassword().app_db_password.get_secret_value()
    if not password:
        raise ValueError("app_db_password is empty")
    raw = get_engine().raw_connection()
    try:
        connection = raw.driver_connection
        assert isinstance(connection, PsycopgConnection)  # noqa: S101 - narrows the type
        # libpq hashes the password first, so the plaintext reaches neither the server nor its log.
        connection.pgconn.change_password(b"tl_app", password.encode())
    finally:
        raw.close()
    print("Set the password of tl_app")


def train_model(args: argparse.Namespace) -> None:
    """Train and activate an Isolation Forest model from stored ML windows."""
    with get_sessionmaker().begin() as db:
        model = run_training(db, Path(args.dir), synthetic=args.synthetic, seed=args.seed)
        detail = {
            "model_version_id": str(model.id),
            "state": model.state.value,
            "synthetic": args.synthetic,
        }
        target = AuditTarget(type="model_version", id=str(model.id))
        write_audit(db, CLI_ACTOR, "model.train", target, SUCCESS, detail)
        print(f"Trained model {model.id} (state={model.state.value}, version={model.version})")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.cli", description="ThreatLens admin")
    commands = parser.add_subparsers(required=True, metavar="command")
    roles = [role.value for role in Role]

    command = commands.add_parser("create-user", help="add an account")
    command.add_argument("--email", required=True)
    command.add_argument("--role", required=True, choices=roles)
    command.add_argument(
        "--password-stdin", action="store_true", help="read the password from standard input"
    )
    command.set_defaults(run=create_user)

    command = commands.add_parser("set-role", help="change an account's role")
    command.add_argument("--email", required=True)
    command.add_argument("--role", required=True, choices=roles)
    command.set_defaults(run=set_role)

    command = commands.add_parser("disable-user", help="block an account and end its sessions")
    command.add_argument("--email", required=True)
    command.set_defaults(run=disable_user)

    command = commands.add_parser("enable-user", help="allow a disabled account again")
    command.add_argument("--email", required=True)
    command.set_defaults(run=enable_user)

    command = commands.add_parser("retention-cleanup", help="delete events over 30 days old")
    command.set_defaults(run=retention_cleanup)

    command = commands.add_parser(
        "set-app-db-password", help="deployment: give tl_app its password (run as the owner)"
    )
    command.set_defaults(run=set_app_db_password)

    command = commands.add_parser(
        "train-model", help="fit and activate an Isolation Forest model from ML windows"
    )
    command.add_argument("--dir", required=True, help="directory to save the skops artifact")
    command.add_argument(
        "--synthetic",
        action="store_true",
        help="train on simulator windows (always marks the model provisional)",
    )
    command.add_argument("--seed", type=int, default=42)
    command.set_defaults(run=train_model)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        args.run(args)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
