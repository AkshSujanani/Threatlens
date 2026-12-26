"""Imports every ORM model so that `Base.metadata` is complete.

Alembic and any code that runs without the API (worker, CLI) should import this module.
"""

from app.core.db import Base
from app.core.models import AuditLog
from app.modules.alerts.models import Alert, AlertFinding, AlertRelationship
from app.modules.auth.models import User, UserSession
from app.modules.detection.models import Finding, FindingEvent, MlWindow, ModelVersion
from app.modules.devices.models import AgentCredential, Device, EnrolmentToken
from app.modules.events.models import StoredEvent
from app.modules.incidents.models import Incident, IncidentTimelineEntry
from app.modules.ingest.models import IngestBatch
from app.modules.risk.models import RiskScore

__all__ = [
    "AgentCredential",
    "Alert",
    "AlertFinding",
    "AlertRelationship",
    "AuditLog",
    "Base",
    "Device",
    "EnrolmentToken",
    "Finding",
    "FindingEvent",
    "Incident",
    "IncidentTimelineEntry",
    "IngestBatch",
    "MlWindow",
    "ModelVersion",
    "RiskScore",
    "StoredEvent",
    "User",
    "UserSession",
]
