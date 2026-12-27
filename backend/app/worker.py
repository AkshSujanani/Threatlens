"""Single worker. A durable lease survives rollback of all batch side effects."""

import logging
import os
from datetime import UTC, datetime
from itertools import groupby
from time import monotonic, sleep
from typing import NamedTuple

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.contracts.enums import BatchStatus
from app.contracts.pipeline import CorrelationState
from app.core.db import get_sessionmaker
from app.core.logging import configure_logging
from app.models import Device, IngestBatch, StoredEvent
from app.modules.detection.pipeline import PlatformServices, detect
from app.modules.detection.service import HISTORY, SKEW, evaluate_rules
from app.modules.detection.windows import close_windows
from app.modules.events.service import enrich, enriched

logger = logging.getLogger(__name__)

CLAIM = text("""
UPDATE ingest_batches SET
  status = CASE WHEN attempts >= 3 THEN 'dead' ELSE 'running' END,
  attempts = attempts + 1,
  lease_until = now() + interval '60 seconds'
WHERE id = (SELECT id FROM ingest_batches
            WHERE status = 'queued' OR (status = 'running' AND lease_until < now())
            ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 1)
RETURNING id, status, attempts
""")


class Claim(NamedTuple):
    id: int
    status: str
    attempts: int


def claim(db: Session) -> Claim | None:
    row = db.execute(CLAIM).one_or_none()
    return Claim(*row) if row else None


def rebuild(db: Session) -> CorrelationState:
    state = CorrelationState()
    latest = (
        select(
            StoredEvent.device_id,
            func.max(func.least(StoredEvent.occurred_at, StoredEvent.received_at + SKEW)).label(
                "mark"
            ),
        )
        .join(IngestBatch)
        .where(IngestBatch.status == BatchStatus.DONE)
        .group_by(StoredEvent.device_id)
        .subquery()
    )
    query = (
        select(StoredEvent, Device)
        .join(Device)
        .join(IngestBatch, IngestBatch.id == StoredEvent.ingest_batch_id)
        .join(latest, StoredEvent.device_id == latest.c.device_id)
        .where(
            IngestBatch.status == BatchStatus.DONE,
            StoredEvent.occurred_at >= latest.c.mark - HISTORY,
        )
        .order_by(StoredEvent.ingest_batch_id, StoredEvent.occurred_at, StoredEvent.id)
    )
    for _, rows in groupby(db.execute(query), lambda pair: pair[0].ingest_batch_id):
        evaluate_rules([enriched(row, device) for row, device in rows], state)
    return state


def process(db: Session, job: Claim, state: CorrelationState, services: PlatformServices) -> None:
    if job.status != BatchStatus.RUNNING:
        return
    batch = db.scalar(
        select(IngestBatch)
        .where(
            IngestBatch.id == job.id,
            IngestBatch.status == BatchStatus.RUNNING,
            IngestBatch.attempts == job.attempts,
        )
        .with_for_update()
    )
    if not batch:
        return
    events = enrich(db, job.id)
    for draft in evaluate_rules(events, state):
        detect(db, services, events[0].device, draft)
    batch.status = BatchStatus.DONE
    batch.lease_until = None
    batch.last_error = None


class Worker:
    def __init__(self, sessions: sessionmaker[Session], services: PlatformServices | None = None):
        self.sessions = sessions
        self.services = services or PlatformServices()
        self.state: CorrelationState | None = None

    def step(self) -> bool:
        with self.sessions.begin() as db:
            if self.state is None:
                self.state = rebuild(db)
            job = claim(db)
        if job is None:
            return False
        if job.status == BatchStatus.DEAD:
            logger.error("Batch %d exhausted retries", job.id)
            return True
        try:
            with self.sessions.begin() as db:
                process(db, job, self.state, self.services)
        except Exception as exc:
            self.state = None
            with self.sessions.begin() as db:
                batch = db.get(IngestBatch, job.id, with_for_update=True)
                if batch and batch.attempts == job.attempts and batch.status == BatchStatus.RUNNING:
                    batch.last_error = type(exc).__name__
            raise
        return True

    def run(self) -> None:
        next_close = 0.0
        while True:
            try:
                busy = self.step()
                if monotonic() >= next_close:
                    with self.sessions.begin() as db:
                        closed = close_windows(db, self.services, datetime.now(UTC))
                    next_close = monotonic() + (1 if closed else 10)
                if not busy:
                    sleep(1)
            except Exception as exc:
                logger.error("Worker operation failed (%s)", type(exc).__name__)
                sleep(1)


if __name__ == "__main__":
    configure_logging(os.getenv("LOG_LEVEL", "INFO").upper())
    Worker(get_sessionmaker()).run()
