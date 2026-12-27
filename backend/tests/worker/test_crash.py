"""Kill a real worker with writes in flight, using a private schema in the test database."""

import multiprocessing
import os
from uuid import uuid4

from sqlalchemy import Engine, create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.schema import CreateSchema, DropSchema

from app.core.db import database_url, get_engine
from app.models import Alert, Base, Finding, Incident, IngestBatch
from app.modules.detection.pipeline import PlatformServices
from app.worker import Worker
from tests.ingest.support import agent, event
from tests.worker.test_worker import AT, SERVICES, queue, raise_alert


def isolated(schema: str) -> Engine:
    return create_engine(database_url(), connect_args={"options": f"-c search_path={schema}"})


def interrupt(db: Session, alert: Alert) -> Incident | None:
    db.flush()
    os._exit(72)


def child(schema: str) -> None:
    Worker(sessionmaker(isolated(schema)), PlatformServices(raise_alert, interrupt)).step()


def test_process_death() -> None:
    schema = f"pipeline_{uuid4().hex}"
    with get_engine().begin() as conn:
        conn.execute(CreateSchema(schema))
    engine = isolated(schema)
    try:
        Base.metadata.create_all(engine)
        sessions = sessionmaker(engine)
        with sessions() as db:
            queue(db, agent(db), event("1102", AT))
        process = multiprocessing.get_context("spawn").Process(target=child, args=(schema,))
        process.start()
        process.join(timeout=45)
        if process.is_alive():
            process.kill()
            process.join()
        assert process.exitcode == 72
        with sessions.begin() as db:
            row = db.scalars(select(IngestBatch)).one()
            assert row.attempts == 1 and row.status == "running"
            assert db.scalar(select(Finding)) is db.scalar(select(Alert)) is None
            row.lease_until = AT
        assert Worker(sessions, SERVICES).step()
        with sessions() as db:
            assert db.scalars(select(Finding)).one().id
            assert db.scalars(select(Alert)).one().id
            assert db.scalars(select(IngestBatch)).one().status == "done"
    finally:
        engine.dispose()
        with get_engine().begin() as conn:
            conn.execute(DropSchema(schema, cascade=True))
